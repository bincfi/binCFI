# SPDX-License-Identifier: BSD-2-Clause
"""Generate and build a binCFI image from Docker's startup metadata."""

import json
import re
import subprocess
import sys
from pathlib import Path

LOADER = "/lib64/ld-bincfi64.so.2"
STORE = "/var/lib/bincfi"
PREFIX = "/opt/bincfi"


def add_parser(sub):
    docker = sub.add_parser("docker", help="generate a Dockerfile or build a protected application image")
    commands = docker.add_subparsers(required=True)
    for name, help_text in (("generate", "write a Dockerfile"), ("harden", "build a new image")):
        p = commands.add_parser(name, help=help_text)
        p.add_argument("image", help="local image or registry reference to pull if missing")
        p.add_argument("--mode", choices=["wait", "deny"], default="wait", help="policy after prewarming (default: wait)")
        p.add_argument("--toolkit", help="existing Phase B toolkit image instead of building it from PyPI")
        p.add_argument("--prewarm", action="append", default=[], metavar="PROGRAM",
                       help="additional program or library in the image (repeatable)")
        if name == "generate":
            p.add_argument("-o", "--output", type=Path, help="write a new file instead of stdout")
        else:
            p.add_argument("-t", "--tag", required=True, help="new image tag")
            p.add_argument("--validate", action="store_true", help="check loader and store access as the image user")
        p.set_defaults(func=run, build=name == "harden")


def toolkit_stage():
    """Inline the Phase B build so even docker build - needs no context files."""
    assets = Path(__file__).with_name("_docker")
    if not assets.exists():  # editable checkout
        assets = Path(__file__).resolve().parents[2] / "docker"
    recipe = (assets / "Dockerfile").read_text()
    build, marker, _ = recipe.partition("COPY bundle.sh /tmp/")
    if not marker:
        raise ValueError("unexpected toolkit Dockerfile")
    lines = [build[build.index("FROM "):].rstrip()]
    for script in ("bundle.sh", "prepare", "launch"):
        dest = "/tmp/bundle.sh" if script == "bundle.sh" else f"{PREFIX}/{script}"
        write = "import pathlib,sys; p=pathlib.Path(sys.argv[1]); p.write_text(sys.argv[2]); p.chmod(0o755)"
        lines.append("RUN " + json.dumps(["python", "-c", write, dest, (assets / script).read_text()]))
        if script == "bundle.sh":
            lines.append("RUN sh /tmp/bundle.sh")
    return "\n".join(lines)


def reference(value):
    # References go into FROM instructions. Docker checks the full registry grammar.
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/@-]*", value):
        raise ValueError(f"invalid Docker image reference {value!r}")
    return value


def tag_name(name):
    """Compare common Docker Hub aliases and implicit latest tags."""
    name = name.removeprefix("docker.io/").removeprefix("index.docker.io/").removeprefix("library/")
    return name if ":" in name.rsplit("/", 1)[-1] else name + ":latest"


def inspect(image):
    reference(image)
    command = ["docker", "image", "inspect", image]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        if "no such image" not in result.stderr.lower() and "no such object" not in result.stderr.lower():
            raise ValueError(result.stderr.strip() or f"could not inspect {image}")
        subprocess.run(["docker", "pull", image], stdout=sys.stderr, check=True)
        result = subprocess.run(command, stdout=subprocess.PIPE, text=True, check=True)
    return json.loads(result.stdout)[0]


# Run only in the preparation stage. A script often execs its first argument
# (the server in CMD). Resolve that name in the app's PATH, before prepare
# prepends its private compiler directory. Ordinary arguments stay arguments.
SCRIPT_PREPARE = """import os, shutil, sys
candidate, prepare, program, *extra = sys.argv[1:]
entry = shutil.which(program)
if not entry:
    sys.exit(f"binCFI: cannot find executable {program!r}")
with open(entry, "rb") as stream:
    if stream.read(2) == b"#!":
        server = shutil.which(candidate)
        if server:
            extra.append(server)
os.execv(prepare, [prepare, entry, *extra])
"""


def generate(args, info):
    if (info["Os"], info["Architecture"]) != ("linux", "amd64"):
        raise ValueError("binCFI requires a linux/amd64 image")
    config = info["Config"]
    entry = config.get("Entrypoint") or []
    cmd = config.get("Cmd") or []
    user = config.get("User") or "0:0"
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+(:[a-zA-Z0-9_.-]+)?", user):
        raise ValueError("unsupported image USER")
    if config.get("OnBuild"):
        raise ValueError("use an application image without ONBUILD instructions")
    for mount in config.get("Volumes") or {}:
        if any(Path(mount) == path or Path(mount) in path.parents or path in Path(mount).parents
               for path in map(Path, (STORE, PREFIX, LOADER))):
            raise ValueError(f"volume {mount} overlaps a binCFI path")
    if not (entry or cmd):
        raise ValueError("image has no ENTRYPOINT or CMD")
    program = (entry or cmd)[0]
    if any(not p or p.startswith("-") or "\x00" in p for p in [program, *args.prewarm]):
        raise ValueError("expected program paths or names")
    wait = args.mode == "wait"
    if not wait and not program.startswith("/"):
        raise ValueError("deny requires an absolute ELF startup path")
    toolkit = f"FROM {reference(args.toolkit)} AS build" if args.toolkit else toolkit_stage()
    # Only exec-form JSON instructions contain application arguments. Never run
    # the image's default command to discover its dependencies.
    lines = [
        toolkit,
        f"FROM {reference(args.image)} AS app",
        "FROM app AS prepare",
        "USER 0",
        'RUN ["/bin/sh", "-ec", "test -x /lib64/ld-linux-x86-64.so.2 && '
        'test ! -e /opt/bincfi && test ! -e /var/lib/bincfi && test ! -e /lib64/ld-bincfi64.so.2 '
        '|| { echo \'binCFI requires glibc and unused binCFI paths\' >&2; exit 1; }"]',
        f"COPY --from=build {PREFIX} {PREFIX}",
    ]
    if not wait:
        check = "import sys; sys.exit(0 if open(sys.argv[1], 'rb').read(4)==b'\\x7fELF' else 'deny requires an ELF executable')"
        lines.append("RUN " + json.dumps([f"{PREFIX}/bin/python3.12", "-I", "-c", check, program]))
    prepare = [f"{PREFIX}/prepare", program, *args.prewarm]
    if wait and len(entry) == 1 and cmd and cmd[0] and not cmd[0].startswith("-"):
        prepare = [f"{PREFIX}/bin/python3.12", "-I", "-c", SCRIPT_PREPARE, cmd[0], *prepare]
    lines += [
        "RUN " + json.dumps(prepare),
        "FROM app AS protected",
        f"COPY --from=prepare {LOADER} {LOADER}",
    ]
    if wait:
        lines.append(f"COPY --from=build {PREFIX} {PREFIX}")
    owner = f" --chown={user}" if wait else ""
    wrapper = [f"{PREFIX}/tini", "--", f"{PREFIX}/launch"] if wait else [LOADER]
    lines += [
        f"COPY --from=prepare{owner} {STORE} {STORE}",
        f"ENV BINCFI_STORE={STORE} BINCFI_UNINSTRUMENTED={args.mode} BINCFI_LOG=stderr",
        "ENTRYPOINT " + json.dumps(wrapper + entry),
    ]
    if cmd:
        lines.append("CMD " + json.dumps(cmd))
    return "\n".join(lines) + "\n"


def run(args):
    try:
        info = inspect(args.image)
        content = generate(args, info)
        if not args.build:
            if args.output:
                with args.output.open("x") as out:
                    out.write(content)
            else:
                sys.stdout.write(content)
            return 0
        tag = reference(args.tag)
        if tag_name(tag) in {tag_name(name) for name in [args.image, *(info.get("RepoTags") or [])]}:
            raise ValueError("choose a separate output tag for rollback")
        subprocess.run(["docker", "build", "-t", tag, "-"], text=True, input=content, check=True)
        if args.validate:
            check = f"test -x {LOADER} && test -r {STORE} && test -x {STORE}"
            if args.mode == "wait":
                check += f" && test -x {PREFIX}/launch && test -w {STORE}/tmp"
            subprocess.run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
                            "--entrypoint", "/bin/sh", tag, "-ec", check], check=True)
        return 0
    except subprocess.CalledProcessError as exc:
        print(f"bincfi: docker {exc.cmd[1]} failed (exit {exc.returncode})", file=sys.stderr)
        return 1
    except (ValueError, OSError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2

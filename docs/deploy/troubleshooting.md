# Troubleshoot deployment

First run the same workload with its original loader and configuration. Keep
the original image tag or executable available. Record the failing command,
binCFI version, image digest and the first error in stderr.

## The CLI has no Docker command

```bash
command -v bincfi
bincfi --version
bincfi docker --help
```

The 0.4.0 PyPI release supports native programs. For the Docker CLI, follow
the [checkout instructions](../docker.md#harden-an-existing-image). From the
repository root, `uv run --locked bincfi docker --help` selects the checkout
even if a different executable appears first in your shell's PATH.

## Docker cannot build the image

Run `docker info` to check your daemon connection. For a local image,
replace `myapp:original` with its tag and inspect its startup configuration.

```bash
docker image inspect myapp:original --format \
  '{{.Os}}/{{.Architecture}} user={{.Config.User}} entry={{json .Config.Entrypoint}} cmd={{json .Config.Cmd}}'
```

- **Wrong platform or missing loader.** Use a Linux amd64 image with a
  compatible glibc loader and `/bin/sh`. Start with Debian bookworm slim.
  Alpine/musl and distroless images are outside this integration's scope.
- **Missing startup command.** Set an explicit `ENTRYPOINT` or `CMD` in
  the app image. For deny, start with an absolute path to an ELF executable.
  Use wait for a script or a name resolved through PATH.
- **Path conflict.** Reserve `/opt/bincfi`, `/var/lib/bincfi` and
  `/lib64/ld-bincfi64.so.2`. Check inherited volumes, including parent paths.
- **Build cannot download dependencies.** Build the [toolkit](dockerfile.md#toolkit-checks)
  once where dependencies are reachable. Make the image available to your
  builder and pass `--toolkit bincfi-toolkit:phase-b`.

## Wait mode fails or startup is slow

For the [CLI example](../docker.md), check the default user and store access.
This diagnostic overrides the entrypoint and runs an ordinary shell.

```bash
docker run --rm --network none --entrypoint /bin/sh myapp:protected -ec '
  id
  ls -ld /var/lib/bincfi /var/lib/bincfi/tmp
  test -w /var/lib/bincfi/tmp
'
```

The daemon and the app must share a UID. Remove unintended user overrides
and mounts hiding the store. Wait needs writable storage for new copies and
its socket. For a read-only workload, test a fully prepared deny image.

A first load can take time. Inspect `docker logs CONTAINER` and the running
container's `/var/lib/bincfi/bincfid.log` before removing it. Add
`--prewarm /path/to/plugin.so` when rebuilding if a required library is
already present at build time. Allow time for remaining cold rewrites in
readiness checks. `BINCFI_WAIT_TIMEOUT` sets a limit in seconds.

## Deny reports an uninstrumented module

Use the path from the error to extend the build with `--prewarm`. Rebuild
after any change to the application, glibc or dependencies. Exercise plugins
and reloads before switching traffic. For a module created only at runtime,
[use wait](index.md#how-prewarming-and-wait-work).

## The application responds but protection is unclear

`--validate` checks file access. The [service tests](services.md#verify-protection)
also inspect the running server and its workers. Check that your deployment
preserves the generated entrypoint. Overriding it can bypass the wrapper.
Commands started by `docker exec` and health checks need separate coverage.
Review warnings about unprotected child programs in the [user guide](../usage.md).

## The rootless example fails

Use the same shell and private paths for the loader, store and daemon. Check
that the loader path is short enough and that the filesystem allows execution.
If `/tmp` is mounted with `noexec`, use a short private directory on an
executable filesystem instead. Recreate the loader after a glibc upgrade.
See [the complete rootless example](../installation.md#try-it-without-root).

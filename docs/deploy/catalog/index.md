# Pre-hardened images

This catalog lists Linux amd64 images that passed the binCFI release checks
and an anonymous pull from GHCR. These are [research builds](https://github.com/bincfi/binCFI/blob/main/SECURITY.md).
Each service uses the [Ubuntu evaluation configuration](../services.md),
including a non-root user, a prewarmed store and wait mode.

<!-- RELEASE_IMAGES -->
No public release images are listed yet. You can [harden your own image](../../docker.md)
or [build a service locally](../services.md).
<!-- END_RELEASE_IMAGES -->

## Using a release

Image tags such as `X.Y.Z` identify the binCFI release. Each service also has
a tag with its application package version. `latest` moves after verification.
Use the digest in the example to reproduce a deployment. For a rollback, select
an earlier release below the same service and restore its configuration too.

Wait mode requires a writable container layer. Keep the default entrypoint and
UID. The cache examples are ephemeral and listen on container loopback. Use
the in-container tests rather than publishing the cache ports.

Startup samples cover container creation through the first TCP connection
with a prewarmed image, once per loader on the release runner. Image sizes
are Docker's reported bytes converted to decimal MB. See the
[verification procedure](../services.md#verify-protection) and
[troubleshooting guide](../troubleshooting.md).

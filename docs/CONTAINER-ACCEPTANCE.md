# Container release acceptance

Tagged releases run the existing strict application gate first. The container workflow then builds and loads a single Linux/amd64 candidate into the runner's Docker daemon, tests the local image ID, and only then logs in and publishes tags for that same local image ID. No second build is performed. Registry publication is not atomic across tags; inspect registry state if a push fails. The image ID is a local config identifier, not a registry manifest digest or a signature.

On a trusted Linux Docker host with Bash and OpenSSL:

```bash
docker build -t veydris:release-candidate .
image_id=$(docker image inspect --format '{{.Id}}' veydris:release-candidate)
bash scripts/container-acceptance.sh "$image_id"
```

CI embeds the checked-out Git SHA into the image and checks strict health against that exact revision after both boot and restart. For a local revision-bound check on a clean checkout, pass `--build-arg VEYDRIS_BUILD_REVISION=<full-sha>` when building and set `VEYDRIS_EXPECTED_REVISION` to that SHA when running acceptance.

The test starts the original image command with a disposable SQLite database and freshly generated test secrets. It uses no host mounts, published ports, external networking, or deployment credentials. The candidate runs non-root with dropped capabilities, no-new-privileges, a 1 GiB memory limit and a 256 PID limit. It checks strict readiness, anonymous health privacy, configured engine labels, the anonymous dashboard/API perimeter, and the homepage; then restarts the same container and repeats the checks. The test container is removed on normal success or failure. Forced runner termination can leave local resources; inspect and remove only the test container on a local host.

This verifies selected container behavior only. It does not verify Turso, persisted storage across replacement, application worker egress isolation, external integrations, load capacity, accessibility, full security, or exact production limits. The Docker build itself still needs dependency network access. No live scan or integration is enabled. Actual Docker and GitHub release results are required before marking this acceptance complete in the release ledger.

References: [Docker test before push](https://docs.docker.com/build/ci/github-actions/test-before-push/), [none network driver](https://docs.docker.com/engine/network/drivers/none/), [docker run](https://docs.docker.com/reference/cli/docker/container/run/).

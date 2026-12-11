# mnmsw-sample-app

A small HTTP service whose job is to be **built, scanned, signed and deployed** by the homelab's CI/CD pipeline
(Jenkins on the [mnmsw-k8s](https://github.com/iam-sebastien/mnmsw-k8s) cluster). The service itself is deliberately
plain: a WSGI application using only the standard library, served by gunicorn.

| Route | What it does |
|---|---|
| `GET /` | service name and version (`APP_VERSION`, set when the image is built) |
| `GET /healthz` | `ok`, for liveness and readiness probes |
| `GET /api/greet?name=Ada` | a greeting; `name` is 1-40 of letters, digits, space, `.`, `_`, `-`, anything else is a 400 |
| `GET /metrics` | request counters in the Prometheus text format |

Every response carries hardening headers (CSP, `nosniff`, `DENY` framing, no caching).

## Run the tests

```bash
python3 -m unittest discover -s tests -t . -v
```

With coverage (what the pipeline hands to SonarQube): `pip install -r requirements-dev.txt`, then
`coverage run -m unittest discover -s tests -t . && coverage xml`.

## Image

```bash
docker build --build-arg APP_VERSION=local -t mnmsw-sample-app .
docker run --rm -p 8080:8080 mnmsw-sample-app
```

The base image is pinned by digest and the dependency install checks hashes. The container runs as uid 10001; with a
read-only root filesystem, mount an `emptyDir` at `/tmp` (gunicorn's heartbeat files).

## Pipeline

The `Jenkinsfile` is run by Jenkins on the homelab cluster (job `mnmsw-sample-app`, defined in
[mnmsw-k8s](https://github.com/iam-sebastien/mnmsw-k8s)). Manual for now, one stage more per run (parameter `UP_TO`):

1. **test**: unit tests with coverage (`coverage.xml` is archived).
2. **build**: Kaniko builds the Dockerfile and pushes it to the registry in Nexus (`registry.lab.internal`), tagged
   `<commit>-<build number>`. Without the registry credential it builds and does not push.
3. **scan**: Trivy scans the pushed image by digest and writes its SBOM (CycloneDX). Report-only for now.
4. **sign**: Cosign signs the image and attests the SBOM with a key held as a sealed secret, then verifies both.

Still to come, one pull request each: Gitleaks, SonarQube and Trivy on the source; deploy to staging; OWASP ZAP;
approval and promotion through Argo CD. See the roadmap in mnmsw-k8s for the order and the reasons.

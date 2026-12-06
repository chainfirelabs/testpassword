# TestPassword

<p align="center">
  <img src="testpassword-screenshot.png" alt="TestPassword web UI checking a password against SHA1 and NTLM breach data" width="440">
</p>

Check passwords against the Have I Been Pwned breach data, fully offline, from a
web UI, a [command-line client](src/client/README.md), or any tool that speaks
the [HIBP range API](#4-use-it-from-other-tools) (for example an authentik
policy).

## 1. Pick a deployment

The breach data needs about **141 GiB of disk in about 2.1 million files** for
both formats (SHA1 78 GiB, NTLM 63 GiB), so plan storage first. The Docker
Compose deployments download both; the Helm chart downloads **SHA1 only** unless
you add NTLM. With S3, the download is staged on local disk before upload, so
the host needs that much disk as well as the bucket.

With Docker Compose, keep the data on the host's disk or in an S3 bucket you
already run:

| Folder | Use it for |
| --- | --- |
| [`deploy/standalone`](deploy/standalone/) | Docker Compose, data on the host's disk. The simplest option. |
| [`deploy/external-s3`](deploy/external-s3/) | Docker Compose, data in an S3 bucket you provide (AWS or compatible). |
| [`deploy/helm/testpassword`](deploy/helm/testpassword/) | Kubernetes: a Helm chart, data on a PVC or NFS (default) or in an S3 bucket you provide. |

## 2. Start it

```sh
cd deploy/<folder>
cp .env.example .env               # fill in what it asks for
docker compose up -d               # web UI on https://localhost
id=$(docker compose run -d ingest) # download the breach data; takes a few hours
docker logs -f "$id"               # watch progress
```

The folder's README has the exact steps.
Lookups work while the data loads, but "not found" is only conclusive once it
finishes. Until a format's data exists, the web UI, API and CLI do not offer it.

On Kubernetes, install the chart from GitHub Container Registry instead; see the
[chart README](deploy/helm/testpassword/README.md) for storage, NFS, S3 and proxy
options:

```sh
helm install testpassword oci://ghcr.io/chainfirelabs/testpassword/charts/testpassword \
  --version 1.3.2 -n testpassword --create-namespace -f my-values.yaml
```

Images are published to `ghcr.io/chainfirelabs/testpassword/` as `pwned-api`,
`pwned-api-s3` and `pwned-downloader`, tagged `vX.Y.Z`, `X.Y.Z` and `latest`.
Pin a release tag in production.

## 3. Open it to your network

By default the web UI only answers on this machine, with a self-signed
certificate. In the deployment folder:

1. Put your certificate's `fullchain.pem` and `privkey.pem` in `proxy/certs/`,
   readable by UID 65532.
2. Copy `proxy/tls.yaml.example` to `proxy/dynamic/tls.yaml`.
3. Set `PWNED_WEB_BIND` in `.env` to the address to listen on, then run
   `docker compose up -d` again.

## 4. Use it from other tools

The API checks plaintext passwords or hashes (`POST /check`), and also answers
the same k-anonymity range queries as the public Have I Been Pwned API:

```sh
# First 5 hex characters of the SHA1 hash; lines are SUFFIX:COUNT.
curl https://testpassword.example.com/range/5BAA6
curl https://testpassword.example.com/range/8846F?mode=ntlm   # NTLM, if loaded
```

`Add-Padding: true` pads the answer with fake zero-count entries, as HIBP does.
`X-Pwned-Data-Complete: false` means the data is still loading, so a miss is not
conclusive. `GET /api/info` lists `available_formats`; a format without data
answers 404 here and 400 from `/check`.

### authentik

authentik's built-in Have I Been Pwned policy only calls the public API. To use
your own server instead, create an **Expression Policy** and bind it as a
validation policy on the prompt stage where users set a password (change
`password` if your prompt field has another name):

```python
import hashlib

password = request.context.get("prompt_data", {}).get("password")
if not password:
    return True
digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
try:
    resp = requests.get(
        f"https://testpassword.example.com/range/{digest[:5]}",
        headers={"Add-Padding": "true"},
        timeout=5,
    )
    resp.raise_for_status()
except Exception as exc:
    ak_logger.warning("TestPassword lookup failed", error=str(exc))
    ak_message("Password could not be checked right now; try again later.")
    return False  # fail closed; return True to fail open
for line in resp.text.splitlines():
    suffix, _, count = line.partition(":")
    if suffix.strip().upper() == digest[5:] and int(count) > 0:
        ak_message("This password has appeared in a data breach. Choose a different one.")
        return False
return True
```

Only the first 5 characters of the hash leave authentik, and they only go to
your server.

## Upgrading from 1.0

- New: a Helm chart for Kubernetes, the HIBP-compatible `GET /range` endpoint,
  and an optional HTTP(S) proxy for the chart's ingest job (`ingest.proxy`).
- The chart downloads SHA1 only by default; set `ingest.formats: [sha1, ntlm]`
  for NTLM too. The compose deployments still download both.
- `POST /check` without `formats` checks every format the server has data for.
  It answers 503 while no data is loaded at all, and 400 if you name a format
  whose data is missing.
- The CLI's `--formats` now defaults to `available`; pass `both` to require
  both formats as before.
- The Docker Compose deployments are now `standalone` (local disk) and
  `external-s3` (your bucket). `standalone-s3` (bundled SeaweedFS) and
  `split` are gone. To serve from a second host, run `external-s3` there with
  read-only keys and skip the ingest step.
- The Helm chart is versioned with the app: chart `1.3.2` deploys TestPassword
  1.3.2. Earlier chart versions (0.5.x) shipped with 1.3.0. The chart's default
  ingest time limit is now 48h.
- A first download that was stopped part-way no longer makes every later run
  fail with "Output directory ... already exists and is not empty": the next
  run downloads it again from the start.
- Third-party images are pinned by their most specific version tag instead of
  a digest, so rebuilding picks up base-image security patches.

## More

- [Operating it](docs/operations.md): data jobs, S3 storage, limits.
- [Building the images](docs/building.md): CI, proxies, mirrors, development.

## Licence

TestPassword is [MIT licensed](LICENSE). The `pwned-downloader` image bundles the
BSD-3-Clause [Pwned Passwords downloader](https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader);
its notice ships in the image and is reproduced in
[`src/database/THIRD-PARTY-NOTICES`](src/database/THIRD-PARTY-NOTICES). The breach data is
downloaded from Have I Been Pwned at runtime and is not redistributed by this project.
TestPassword is not affiliated with or endorsed by Have I Been Pwned.

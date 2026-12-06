# TestPassword Helm chart

Deploys the TestPassword web UI and API, plus the job that downloads the Have I
Been Pwned data, on Kubernetes 1.23 or later.

The API reads the breach data from one of two backends:

- **`dir`** (default): range files on a mounted volume, either a PVC or NFS.
- **`s3`**: a bucket you already run, given by URL and keys. The chart never
  creates buckets and never runs an S3 server.

The images are the same three the compose deployments use: `pwned-api`,
`pwned-api-s3` and `pwned-downloader`. By default the chart pulls
`v<appVersion>`, which is the tag CI builds for a release.

## Before you install

- **Storage:** by default ingest downloads **SHA1 only**, about **78 GiB in
  about 1 million files**. NTLM is downloaded only if you ask for it with
  `ingest.formats: [sha1, ntlm]`, which brings the total to about 141 GiB in
  about 2.1 million files (measured in 2026-09). The default volume is 200Gi,
  enough for both formats with room to grow.
  - Check **inodes** as well as space. Some NFS appliances and quotas limit
    the number of files per share.
  - For SHA1 alone, about 100Gi leaves room to grow.
- **Sharing:** the API pods and the ingest job mount the same volume, usually
  from different nodes. The default PVC therefore asks for **ReadWriteMany**
  (see [Access modes](#access-modes)).
- **Ingress controller:** the chart creates an `Ingress` for
  `ingress.hosts`. TLS comes from your controller or from cert-manager.

## Install

### From GitHub Container Registry

Each release publishes the chart as an OCI artifact next to its images. No
`helm repo add` and no login are needed:

```sh
helm install testpassword oci://ghcr.io/chainfirelabs/testpassword/charts/testpassword \
  --version 1.3.2 -n testpassword --create-namespace -f my-values.yaml
helm show values oci://ghcr.io/chainfirelabs/testpassword/charts/testpassword --version 1.3.2
```

Flux can track it with an OCI `HelmRepository`:

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata:
  name: testpassword
  namespace: flux-system
spec:
  type: oci
  interval: 1h
  url: oci://ghcr.io/chainfirelabs/testpassword/charts
```

A chart version is published when a `vX.Y.Z` release tag is pushed; versions
that are already published are skipped, so bump `version` in `Chart.yaml` to
publish a change.

### From a checkout

```sh
helm install testpassword deploy/helm/testpassword -n testpassword --create-namespace \
  --set ingress.hosts[0].host=testpassword.example.com \
  --set ingress.hosts[0].paths[0].path=/
```

That installs the defaults: the `dir` backend on a 200Gi ReadWriteMany PVC
from the cluster's default StorageClass. Then load the data, which takes
hours:

```sh
job=ingest-$(date +%s)
kubectl -n testpassword create job --from=cronjob/testpassword-ingest "$job"
kubectl -n testpassword logs -f "job/$job"
```

Lookups work while ingest runs, but "not found" only counts once that format
has finished. To refresh automatically, set `ingest.schedule` (cron syntax,
optionally with `ingest.timeZone`). To start a first ingest during the
install, set `ingest.runOnInstall=true`.

The recipes below are values files, used as `helm install ... -f my-values.yaml`.

### NFS through csi-driver-nfs

```yaml
dir:
  pvc:
    storageClass: nfs-csi
```

### NFS without a CSI driver, using a static PV

The chart creates the PV, so you can set mount options. Helm needs permission
to create PersistentVolumes, which are cluster-scoped.

```yaml
dir:
  type: nfs
  nfs:
    server: nfs.example.lan
    path: /export/testpassword
    mode: pv
    mountOptions: [nfsvers=4.2, nconnect=8, noatime]
```

### NFS without a CSI driver, using an inline volume

This needs nothing beyond the export, and works for installs limited to one
namespace. Kubernetes does not allow mount options on inline NFS volumes.

```yaml
dir:
  type: nfs
  nfs:
    server: nfs.example.lan
    path: /export/testpassword
```

### A PVC made outside the chart

For example, one your cluster admin bound to a static NFS PV:

```yaml
dir:
  type: existingClaim
  existingClaim: pwned-data
```

### External S3

```yaml
backend: s3
s3:
  endpoint: https://s3.example.com
  bucket: pwned               # must already exist
  region: us-east-1
  existingSecret: pwned-s3-read     # keys: accessKey, secretKey
  ingest:
    existingSecret: pwned-s3-write  # optional; defaults to the API's keys
```

Notes on the S3 values:

- **Inline keys:** instead of `existingSecret`, you can set `s3.accessKey`
  and `s3.secretKey` (or `s3.ingest.*`). The chart then stores them in a
  Secret it manages.
- **Plain HTTP:** an `http://` endpoint is refused unless
  `s3.allowInsecureEndpoint=true`, because it would send the keys and data
  unencrypted.
- **Staging volume:** ingest downloads and validates the data before
  uploading it, so it needs a staging volume (`ingest.staging`, 200Gi by
  default). A PVC keeps later downloads incremental. `emptyDir` re-downloads
  everything on every run and needs about 141 GiB of node disk.

### NTLM as well as SHA1

```yaml
ingest:
  formats: [sha1, ntlm]
```

Only needed to check NTLM hashes, for example from Active Directory. The web
UI, the CLI and the API offer only the formats whose data is on the volume:
without NTLM data there is no NTLM option in the UI, and the API refuses NTLM
requests (404 for `/lookup` and `/range`, 400 for `/check`).

### Through an outbound proxy (Squid)

If the cluster reaches the internet only through a proxy, give ingest its URL.
Only the ingest pods get it; the API never talks to the internet.

```yaml
ingest:
  proxy:
    url: http://squid.example.lan:3128
```

- **What goes through it:** the download from `api.pwnedpasswords.com:443`, as
  HTTPS `CONNECT` tunnels, so the proxy must allow `CONNECT` to port 443 for
  that host. With `backend: s3`, the upload goes through it too, unless the
  endpoint's host is in `ingest.proxy.noProxy`.
- **`noProxy`** defaults to `localhost,127.0.0.1,.svc,.cluster.local`, which
  covers an in-cluster S3 endpoint. Add any other host that must be reached
  directly, comma-separated.
- **Credentials:** a URL such as `http://user:pass@squid:3128` works, but in
  values it ends up in the pod spec. Put it in a Secret under the key `url`
  and set `ingest.proxy.existingSecret` instead.
- **Squid tuning:** ingest opens many parallel connections for hours. Raise
  any per-client connection limit (`maxconn` ACLs), and expect the proxy to
  carry about 141 GiB per full download.

## Directory storage

NFS is where the data lives. A PVC is just the way a pod asks Kubernetes for
storage, and it can be NFS or anything else. So `dir.type` chooses **how the
pods reach the storage**, not what kind of storage it is:

| `dir.type` | The chart renders | Needs | Mount options |
| --- | --- | --- | --- |
| `pvc` (default) | A PVC from `dir.pvc.storageClass` | A StorageClass (`csi-driver-nfs`, CephFS, EFS, Azure Files, block…) | On the StorageClass |
| `nfs`, `mode: pv` | A static PV and a PVC bound to it | An NFS export, plus permission to create PVs | `dir.nfs.mountOptions` |
| `nfs`, `mode: inline` | An `nfs:` volume in each pod | Only an NFS export | Not possible |
| `existingClaim` | Nothing; it mounts the named PVC | A PVC made elsewhere | Wherever its PV sets them |

Which to pick:

- **A `csi-driver-nfs` StorageClass exists:** use `pvc`.
- **NFS, no CSI driver, and Helm may create PVs:** use `nfs` with `mode: pv`.
- **NFS, no CSI driver, and installs limited to one namespace:** use `nfs`
  with `mode: inline`.
- **Your admin manages storage:** use `existingClaim`.

How the `mode: pv` volume is set up:

- Its name is `<release>-<namespace>-data`.
- Its reclaim policy is `Retain`, so deleting it never deletes data on the
  export.
- Both the PV and the PVC use `storageClassName: ""` and point at each other,
  so neither can bind to anything else.

### NFS mount options

Use `nfsvers=4.1` or later, so the file lock that ingest takes works across
the network. Add `nconnect=8` for more parallel connections and `noatime` to
skip access-time writes. You can set these through `mode: pv`, a
StorageClass, or an admin-made PV, but never on an inline volume.

### Ownership and permissions

Ingest writes as UID/GID 1000. The API reads as UID 65532. The downloader
creates files `0644` and directories `0755`, so the API can read them without
being in any group.

- **PVC from a StorageClass:** ingest's `fsGroup: 1000` makes a new volume
  writable. With `fsGroupChangePolicy: OnRootMismatch`, Kubernetes skips the
  recursive walk once the volume is set up. The API has no `fsGroup` on
  purpose: one would make the kubelet re-own about 2.1 million files every
  time an API pod starts.
- **NFS (inline, `mode: pv`, and most NFS StorageClasses):** `fsGroup` has
  **no effect**. Prepare the export yourself. For example, on the NFS server:

  ```sh
  mkdir -p /export/testpassword
  chown 1000:1000 /export/testpassword
  chmod 0755 /export/testpassword
  # /etc/exports
  /export/testpassword  10.0.0.0/16(rw,sync,no_subtree_check,root_squash)
  ```

  Nothing in the chart runs as root, so `root_squash` is fine. Exporting
  with `async` speeds ingest up considerably. The data can always be
  downloaded again, so the risk `async` adds (losing recent writes if the
  server crashes) matters less than usual.
- **`csi-driver-nfs`:** whether `fsGroup` is applied depends on the driver
  version and settings. If ingest fails with "permission denied" on `/data`,
  make the subdirectory the driver created writable by UID 1000, for example
  through the StorageClass's `mountPermissions` parameter or with `chown` on
  the server.

### Access modes

ReadWriteOnce means one **node**, not one pod. Kubernetes enforces it only
for storage it attaches to a node, such as cloud disks and iSCSI. It never
enforces it for NFS.

- The chart defaults to ReadWriteMany because the API and ingest mount the
  volume from several nodes. A StorageClass that can't share then fails as
  soon as the PVC is created, instead of later with a `Multi-Attach error`.
- If you set `dir.pvc.accessModes: [ReadWriteOnce]`, the chart still
  installs and the install notes print a warning.
- On block storage, every API pod and the ingest job must then run on one
  node. Pin them with the same `api.nodeSelector` and `ingest.nodeSelector`
  (or `affinity`), and consider `api.replicas: 1`. On NFS, RWO behaves like
  RWX.

## Refreshing the data

How a refresh behaves depends on the backend:

- **`dir`:** a refresh removes the completion marker and rewrites files in
  place. Until validation finishes, which takes hours and longer on NFS, a
  miss means "not found yet", not "not breached".
- **`s3`:** ingest uploads a complete new copy, called a generation, then
  switches the marker over atomically. Lookups stay conclusive throughout.
  Old generations are **never deleted**, so the bucket grows by about
  137 GiB per refresh. Add a lifecycle rule or clean up old `generations/`
  prefixes; see [S3 details](../../../docs/operations.md#s3-details).

How ingest runs:

- **One at a time:** the CronJob uses `concurrencyPolicy: Forbid`. Ingest
  also takes a file lock on the volume, so a manual run started during a
  scheduled one waits instead of clashing. Don't point compose ingest at the
  same export at the same time.
- **Time limit:** a run is stopped after `ingest.activeDeadlineSeconds`
  (48h by default). A direct download to fast local storage takes a few hours,
  but SHA1 to NFS through a proxy has been seen to need more than 12h. A run
  that hits the limit fails with `DeadlineExceeded` and leaves the data marked
  incomplete until a later run finishes. If the stopped run was the first
  download, the next one starts again from the beginning, because the
  downloader only records what it fetched when a run completes.
- **Install Job:** the one started by `ingest.runOnInstall` survives later
  upgrades and is removed `ingest.ttlSecondsAfterFinished` after it ends.

## Upgrades and uninstalling

- `helm upgrade` replaces the API pods. Ingest keeps running: an upgrade
  never deletes a running job.
- `helm uninstall` **keeps** the data volume, and the staging volume in
  `s3` mode. Both carry `helm.sh/resource-policy: keep`, and a static NFS PV
  is also `Retain`.
- Reinstalling with the same release name and namespace picks the kept
  volume up again. To delete the data, delete the PVC (and PV) yourself.

## Configuration

All values, with comments, are in [`values.yaml`](values.yaml). Wrong
combinations fail at install time with a message that names the setting.
Examples: NFS without a server, mount options on an inline volume, S3 without
keys, an `http://` endpoint. [`values.schema.json`](values.schema.json)
rejects typos and unknown keys.

The value files in [`ci/`](ci/) cover each storage and backend combination.
`tests/test_helm.py` renders and checks all of them; run it with
`sh ci/check-chart.sh`.

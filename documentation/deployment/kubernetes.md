# Kubernetes reference manifests

These manifests are an integration blueprint for cluster operators, not a
qualified fresh-cluster installer. The supplied YAML has been parse-checked;
cluster-specific provisioning and offline realm initialization must be completed
by the operator. For a complete guided Linux installation, select a procedure
from [Container installation](containers.md).

The qualified PKI storage baseline is fresh empty v18; no earlier-store/PVC migration is
supplied. See [earlier-deployment boundaries](operations.md#mount-layout-and-earlier-deployments).
Mount the writable `store-container` parent, with PKI state in `store/` and
server-control state outside that child. The entrypoint refuses a legacy root;
a mount-layout change alone does not establish store compatibility.

On Kubernetes the PKI server runs as a single-replica StatefulSet with per-instance
PersistentVolumeClaims, and the nginx edge runs as a horizontally scalable
Deployment. Configuration comes from ConfigMaps, secrets from Secrets, and the
health probes exec `curl` over mutual-TLS. This page walks the reference manifests
under `deploy/k8s/`.

## Why a StatefulSet for the server

The store is a single-writer, durable backend that takes an exclusive advisory
lock on open. Two pods sharing one store volume would contend and risk corruption.
The server therefore runs as a StatefulSet with:

- **A single replica per realm store.** Do not scale the StatefulSet above one
  replica against the same volumes.
- **Per-instance PersistentVolumeClaims** for the store, keyring, artifacts, and
  audit, provisioned from `volumeClaimTemplates`.
- **A headless Service**, so the edge reaches the pod by its stable DNS name.

The nginx edge holds no state, so it is a Deployment (the reference uses two
replicas) fronted by a Service.

## Namespace, configuration, and secrets

The first manifest illustrates the namespace, read-only configuration and secret
objects. Create the namespace first; supply actual site-specific values instead of
applying the placeholder documents.

- A **ConfigMap** carries the server configuration as `server-config.json`.
- A **ConfigMap** carries the certificate-profile documents, one key per file;
  the keys become file names under `/etc/zeroecho/profiles`.
- A **Secret** carries the four passwords, projected into the server with `envFrom`.
- A **Secret** carries the PKCS#12 TLS material, projected at `/etc/zeroecho/tls`.
- A **Secret** carries the health-probe client identity, projected read-only at
  `/etc/zeroecho/health`.

Prepare actual configuration and secrets in a private local directory outside
source control. Use the same TLS file contract as the
[server and nginx image references](image-pki-server.md). The following example
assumes a cluster-operator provisioned directory `SITE` containing the named
configuration files, the five profile JSON files and TLS inputs.
`server-passwords.conf` contains the four runtime passwords as literal
`NAME=value` assignments. Projected secrets and ConfigMaps must match the
cluster paths in the server configuration.

```bash
read -r -p 'Absolute prepared site directory: ' SITE
test -d "$SITE" || exit 1
kubectl create namespace zeroecho-pki
kubectl -n zeroecho-pki create configmap pki-server-config \
  --from-file="$SITE/server-config.json" --from-file="$SITE/profile-bootstrap.json"
kubectl -n zeroecho-pki create configmap pki-server-profiles --from-file="$SITE/profiles"
kubectl -n zeroecho-pki create secret generic pki-server-secrets \
  --from-env-file="$SITE/server-passwords.conf"
kubectl -n zeroecho-pki create secret generic pki-server-tls \
  --from-file="$SITE/tls/server/server-identity.p12" \
  --from-file="$SITE/tls/server/proxy-transport-trust.p12" \
  --from-file="$SITE/tls/server/administrators-trust.p12"
kubectl -n zeroecho-pki create secret generic pki-server-health \
  --from-file="$SITE/tls/health/health-client.pem" \
  --from-file="$SITE/tls/health/health-client-key.pem" \
  --from-file="$SITE/tls/health/health-ca.pem"
kubectl -n zeroecho-pki create secret generic pki-ui-edge-tls \
  --from-file="$SITE/tls/edge/edge.crt" --from-file="$SITE/tls/edge/edge.key"
kubectl -n zeroecho-pki create secret generic pki-ui-admin-trust \
  --from-file="$SITE/tls/admin-trust/admin-ca-bundle.pem"
kubectl -n zeroecho-pki create secret generic pki-ui-upstream-tls \
  --from-file="$SITE/tls/upstream/proxy-client.crt" \
  --from-file="$SITE/tls/upstream/proxy-client.key" \
  --from-file="$SITE/tls/upstream/pki-server-ca.pem"
```

Set `SITE` to the actual dedicated input directory before running these commands.
For an existing namespace, manage the existing objects through your normal
cluster configuration and secrets process.

The configuration ConfigMap uses absolute in-container paths throughout — the TLS
stores at `/etc/zeroecho/tls/...`, the store, keyring, artifacts, audit, and
control log under `/var/lib/zeroecho/...` — so no working-directory-relative
resolution is involved.

## The server StatefulSet

The StatefulSet pins the runtime identity, mounts configuration and state,
tightens the container security context, and defines exec probes.

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: pki-server
  namespace: zeroecho-pki
spec:
  serviceName: pki-server
  replicas: 1
  selector:
    matchLabels: {app: pki-server}
  template:
    metadata:
      labels: {app: pki-server}
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001                 # storage provisioning must also enforce private modes
        fsGroupChangePolicy: OnRootMismatch
      containers:
        - name: pki-server
          image: zeroecho/pki-server:latest
          ports:
            - {name: admin-mtls, containerPort: 8443}
          envFrom:
            - secretRef: {name: pki-server-secrets}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: ["ALL"]}
          volumeMounts:
            - {name: server-config, mountPath: /etc/zeroecho/server-config.json, subPath: server-config.json, readOnly: true}
            - {name: profiles, mountPath: /etc/zeroecho/profiles, readOnly: true}
            - {name: tls, mountPath: /etc/zeroecho/tls, readOnly: true}
            - {name: health, mountPath: /etc/zeroecho/health, readOnly: true}
            - {name: store, mountPath: /var/lib/zeroecho/store-container}
            - {name: keyring, mountPath: /var/lib/zeroecho/keyring}
            - {name: artifacts, mountPath: /var/lib/zeroecho/artifacts}
            - {name: audit, mountPath: /var/lib/zeroecho/audit}
            - {name: tmp, mountPath: /tmp}
```

A few points worth noting:

- **`readOnlyRootFilesystem: true`** with an `emptyDir` mounted at `/tmp` keeps
  the container image immutable at run time; only the declared volumes are
  writable.
- **`fsGroup: 10001`** makes the claims group-writable by the non-root runtime
  user, which removes the manual `chown` step that bind mounts require.
- **The health Secret** is projected with a restrictive default mode, since it
  contains the probe's private key.

The persistent claims are provisioned per instance. Keep the keyring on a separate
claim from the store, and use POSIX filesystem StorageClasses:

```yaml
  volumeClaimTemplates:
    - metadata: {name: store}
      spec:
        accessModes: ["ReadWriteOnce"]
        resources: {requests: {storage: 20Gi}}
    - metadata: {name: keyring}
      spec:
        accessModes: ["ReadWriteOnce"]
        resources: {requests: {storage: 1Gi}}
    - metadata: {name: artifacts}
      spec:
        accessModes: ["ReadWriteOnce"]
        resources: {requests: {storage: 5Gi}}
    - metadata: {name: audit}
      spec:
        accessModes: ["ReadWriteOnce"]
        resources: {requests: {storage: 10Gi}}
```

## Readiness and liveness probes

The admin listener requires a client certificate even for the health routes, so an
HTTP-only probe cannot complete the handshake. Both probes therefore exec `curl`
with the health-probe client identity mounted at `/etc/zeroecho/health`:

```yaml
          readinessProbe:
            exec:
              command:
                - curl
                - -fsS
                - --max-time
                - "4"
                - --cert
                - /etc/zeroecho/health/health-client.pem
                - --key
                - /etc/zeroecho/health/health-client-key.pem
                - --cacert
                - /etc/zeroecho/health/health-ca.pem
                - https://127.0.0.1:8443/health/ready
            initialDelaySeconds: 15
            periodSeconds: 10
            failureThreshold: 6
          livenessProbe:
            exec:
              command: [ ... same identity ... , "https://127.0.0.1:8443/health/live"]
            initialDelaySeconds: 40
            periodSeconds: 20
            failureThreshold: 3
```

Readiness targets `/health/ready`, which returns `200` only when the realm is ready
to serve; liveness targets `/health/live`, which confirms the process is up. See
[Operations](operations.md#health-endpoints) for the semantics.

## Services and the edge

The server's Service is headless (`clusterIP: None`) and exposes the admin port to
the cluster's internal DNS only. The nginx Deployment reaches it by its fully
qualified service name, set through `PKI_UPSTREAM`:

```yaml
          env:
            - {name: NGINX_SERVER_NAME, value: "pki.example.com"}
            - {name: NGINX_HTTPS_PORT, value: "8443"}
            - {name: PKI_UPSTREAM, value: "pki-server.zeroecho-pki.svc.cluster.local:8443"}
            - {name: PKI_PROXY_SSL_NAME, value: "zeroecho-admin"}
```

The edge Deployment projects its three TLS material sets from Secrets and probes
its own plaintext `/nginx-health` loopback endpoint. Its Service is a
`LoadBalancer` in the reference manifest; if you place it behind an Ingress, that
Ingress must **pass browser mutual-TLS through** to nginx rather than terminating
it, because nginx is where the administrator certificate is verified.

!!! warning "The edge must terminate browser mutual-TLS"
    Do not offload client-certificate verification to an Ingress controller unless
    it forwards the verified certificate in the exact RFC 9440 form the server
    expects. The reference topology relies on nginx performing both the
    termination and the RFC 9440 forwarding. See
    [Security hardening](security-hardening.md).

## Before deploying to the cluster

Complete these cluster-specific prerequisites before applying the workload
manifests. The reference files contain placeholder values and local image names.

- Select matching published image tags or digests for the server and nginx,
  configure registry pull credentials for private packages, and set the
  actual DNS name, edge port and ingress/load balancer configuration.
- Supply actual schema-v8 server configuration, profile bootstrap configuration,
  certificate commitments, profiles and six Secrets as described above.
- Provision the four persistent volumes for the single server replica with
  local POSIX storage semantics, correct UID/GID and private keyring/store
  permissions. Verify the actual projected TLS file permissions. An `fsGroup`
  setting alone does not establish suitable permissions.
- Initialize the keyring and administrator/approver identities offline against
  the retained PVCs, before starting the permanent server. Use the matching
  server image, its native configuration validator and
  `zeroecho-pki-admin-bootstrap` with the actual configuration. The
  [offline initialization contract](containers-podman-compose.md#7-initialize-a-fresh-realm-offline)
  shows the equivalent operations for a dedicated container host. Adapt them
  to a temporary cluster workload mounting the prepared volumes and ensure
  exclusive access. The reference manifests do not implement a bootstrap Job.
- Verify that the server's readiness probe succeeds and the edge's mTLS trust
  configuration matches the public DNS and the backend identity.

Apply only the operator-prepared workload manifests once these requirements
are met. For example, from a private directory containing the adapted files:

```bash
kubectl apply -f ./10-pki-server.yaml
kubectl -n zeroecho-pki rollout status statefulset/pki-server --timeout=180s
kubectl apply -f ./20-nginx.yaml
kubectl -n zeroecho-pki rollout status deployment/pki-ui --timeout=180s
kubectl -n zeroecho-pki get pods,svc
```

The published endpoint must pass the same administrator mTLS
`/health/ready` check as the [complete Linux installation procedures](containers.md).
Use [Configuration](configuration.md) and [Operations](operations.md)
for the configuration, backup, upgrade and recovery contracts.

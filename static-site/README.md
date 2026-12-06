# caddy-static-site — static sites as OCI image volumes

Serve a static site from a Caddy pod whose **document root is an OCI image**
mounted read-only via a Kubernetes image volume. The asset image lives in your
Apple container store; `kiac load image` copies it into every node's containerd,
and the chart mounts it at `/web`. TLS and auth terminate at your edge reverse
proxy (e.g. Macaddy) — this pod is plain HTTP only.

## Requirements (hard floor, no fallback by design)

| Component | Version | Why |
|---|---|---|
| Kubernetes | **>= 1.36** | Image volumes (`volumes[*].image`) are GA and on by default |
| Container runtime | **containerd 2.x** (or CRI-O 1.31+) | CRI `Mount.image` support |
| Caddy image | `caddy:2.11.9-alpine` | Matches Macaddy's pinned runtime line |

If your cluster is older, upgrade it — this chart intentionally does not
support the initContainer/emptyDir fallback.

## Pipeline

```
edit site/ ──> make image ──> kiac load image ──> helm upgrade
             (apple container   (copies into       (points the pod at
              build)             every node's        the new ref)
                                 containerd)
```

1. **Put your site in `site/`** (index.html, assets, ...).
2. **`make image`** — builds `localhost/static-site:<tag>` with Apple's
   `container` CLI (Containerfile just COPYs `site/` into the image).
3. **`make load`** — `kiac load image localhost/static-site:<tag>` copies it
   into every node VM's containerd. No registry, no push, no pull secrets.
4. **`make install`** — `helm upgrade --install` with `assetImage` set to the
   loaded ref. The Deployment mounts it as an image volume at `/web`.

Then front it: create a Macaddy vhost/route (or any edge proxy) pointing at
the Service — ClusterIP inside the cluster, or the Gateway/HTTPRoute if you
want L7 routing at the edge.

## Values that matter

| Key | Default | Notes |
|---|---|---|
| `assetImage` | `""` (required) | The image ref loaded onto the nodes |
| `caddyImage` | `caddy:2.11.9-alpine` | Pinned; do not use `:latest` |
| `docRoot` | `/web` | Where the asset image is mounted and served from |
| `service.port` | `80` | Plain HTTP; edge proxy handles TLS |
| `gateway.createGatewayRoute` | `true` | Set false if you don't use Gateway API |
| `gateway.parentRefs` / `hostnames` | `[]` | Wire the HTTPRoute to your Gateway |
| `extraCaddyfile` | `""` | Raw Caddyfile lines appended after `file_server` |

## Install example

```sh
make image TAG=v1
make load TAG=v1
helm upgrade --install mysite ./chart \
  --set assetImage=localhost/static-site:v1 \
  --set gateway.hostnames[0]=sites.lab4t.xyz \
  --set gateway.parentRefs[0].name=macaddy-edge
```

## Edge integration (Macaddy)

Macaddy stays a pure reverse proxy: add a vhost (e.g. `sites.lab4t.xyz`) with
a route to the cluster entrypoint — the Gateway/LB address, or the Service's
ClusterIP if Macaddy runs in-cluster. Auth is per-route at the edge, so you can
serve the public site open and put an admin path behind OAuth without touching
this chart.

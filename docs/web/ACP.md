# PNT ACP

The Tabler single-page application is served from `/`. Its overview, node list,
routes, globe, proxy rules and groups, TCP forwards, and Storage have separate URLs.
Development sources include `index.html`, `acp.js`, `acp-globe.js`,
`acp-storage.js`, and the associated stylesheets.
The bundled Tabler CSS and JavaScript are served from the same node. The current
ACP requires no npm build. The React proxy assets are kept for older bundles.

The release kit carries the web archive as input to publication. In a cluster,
the main coordinator unpacks it and publishes regular files under
`system:/var/www/html`. PNT Storage keeps the file versions for each release,
and HTTPS uses the versions that match the installed binary. Other nodes
copy a file into their local PNT Storage when it is first requested and verify
the coordinator's signature and the file checksum. To publish a web directory
for the installed version, run `pnt cache web-publish-directory installed web`
on the main coordinator.

After an upgrade, each node migrates its catalogued web archives once the update
audit is cleared. It retains historical file versions and removes the original
archive only after checking each extracted file in PNT Storage. If verification
fails, the legacy archive remains available for a retry.

Node monitoring reads the JSON snapshot from
`system:/dev/cluster/sensors/<node_id>` through the authenticated HTTP route
`/api/storage/system/dev/cluster/sensors/<node_id>`. The same local snapshot
is available at `system:/dev/sensors`. The node samples CPU, RAM and disk
space every five seconds and keeps recent samples in memory. The ACP refreshes
the selected node every five seconds.

A registered `system:/dev/<device>` uses a local source on the serving node.
The source may be a service-owned snapshot or a read-only mapping to a host
file. Only cluster-readable registrations appear under
`system:/dev/cluster/<device>/<node_id>`. Opening a remote entry reads the
corresponding local device through the authenticated PNT transport. Private
local mappings are visible through the local mount and CLI.

If a proxy change loses its response or the API returns HTTP 503 with
`outcomeUnknown: true`, the ACP reads the original node or group settings
again and checks for the requested change. It never resends the write.
For a priority change, it verifies that the two adjacent exits swapped
places. If the panel cannot confirm the result, check the current settings
before trying again.

Run the WebChecks server described below and use
`node scripts/tests/WebChecks/proxy-browser.cjs <printed-BROWSER_URL>` with Playwright
available to verify proxy rules, groups, and TCP forward dialogs.

The selector in the header switches between the cluster and an individual
node. The cluster Storage section shows areas, replication policy, statistics,
and node access. Choose a node to manage its volumes and inspect its local
blocks by area or volume. Block details show local volume paths, known remote
holders, and available file references. Remote Storage reads and changes use
signed coordinator operations. Refresh Storage from the toolbar after a
background operation or if a node was temporarily unavailable.

In cluster Storage, open a user area and choose **Корзина** to see deleted
files and directories. Use **Восстановить** to restore an item to its original
path or enter another path in the same area. **Удалить навсегда** removes one
item from the trash and **Очистить корзину** clears the area’s trash. Both ask
for confirmation. [PNT Storage trash and CLI commands](../storage/PNT_STORAGE_MOUNTS.md#корзина-pnt-storage)

With the same test server, run
`node scripts/tests/WebChecks/storage-browser.cjs <printed-BROWSER_URL>` to exercise
area and trash management and inspect a real block created by the fixture.

# Globe assets

`cesium.zip` contains the unmodified `Build/Cesium/` files from the official
[CesiumJS 1.146.0 npm package](https://registry.npmjs.org/cesium/-/cesium-1.146.0.tgz),
plus the package's `LICENSE.md` and `ThirdParty.extra.json`. Source maps are omitted.
The archive includes Cesium's bundled Natural Earth II imagery, workers and widgets.
PNT serves it from the Storage web bundle through the authenticated `/assets/cesium/` endpoint.
The node and its API can start before the archive becomes available.

Archive SHA-256: `bd85b84b431b691ec1d03705666a94b7269d93dfb97bf408459a98c055fcf982`.

CesiumJS is licensed under Apache-2.0. The distributed license and third-party
notices are retained in the archive, and Cesium's on-screen credits remain visible.

Run backend checks with `dotnet run --project tests/WebChecks -c Release`.
For browser checks, start the same command with `-- --serve`, then run
`node scripts/tests/WebChecks/browser.cjs <printed-BROWSER_URL>` with Playwright available
via `NODE_PATH` and Google Chrome installed. The browser check blocks external
requests to verify that the globe renders with local assets only. It uses isolated
test identities, manual test coordinates, a random HTTPS port and temporary data.

## Boundaries and place names

`geography.json` is bundled separately and served through the authenticated
`/assets/geography.json` endpoint. It contains country outlines and Russian
country/city names from [Natural Earth v5.1.2](https://github.com/nvkelso/natural-earth-vector/tree/v5.1.2/geojson)
(`ne_50m_admin_0_countries` and `ne_50m_populated_places`). Natural Earth data is
[public domain](https://www.naturalearthdata.com/about/terms-of-use/).

Rebuild with `python scripts/tools/build-geography.py`. The builder keeps exterior country
rings with coordinates rounded to 0.001 degree, country label locations and ranks,
and populated places with at least 500,000 people or national-capital status.
It prefers Russian names and falls back to the source name. Population is used
only to rank map labels, not as current demographic information. The source
GeoJSON is fetched from the pinned GitHub tag, with jsDelivr as a mirror fallback.

The overlay works offline on both base maps, is enabled initially, and can be
toggled with **Границы и названия**. Its browser preference is saved independently
of imagery choice. Labels are filtered by zoom, globe occlusion and screen
collisions, with node and RTT labels taking priority. The overlay uses a separate
Cesium data source so live node updates do not remove country boundaries.

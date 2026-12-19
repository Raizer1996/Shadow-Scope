# Vendored dashboard assets

Third-party files the dashboard used to load from CDNs (unpkg, Google Fonts).
They are served from here so the dashboard works offline and opening it
contacts no other host.

| File | Package | Licence |
|---|---|---|
| `react-18.3.1.development.js` | react 18.3.1 (UMD) | MIT |
| `react-dom-18.3.1.development.js` | react-dom 18.3.1 (UMD) | MIT |
| `babel-standalone-7.29.0.min.js` | @babel/standalone 7.29.0 | MIT |
| `leaflet-1.9.4.js`, `leaflet-1.9.4.css` | leaflet 1.9.4 | BSD-2-Clause |
| `fonts/jetbrains-mono-*.woff2`, `fonts/jetbrains-mono.css` | JetBrains Mono (variable, 400-800) | OFL-1.1 |

Licence texts are in `licenses/`. `manifest.json` records where each file
came from and its SHA-384; `tests/test_dashboard_assets.py` checks the files
against it.

- The files are byte-for-byte what the CDN served. The three script hashes
  equal the `integrity` values the page carried before; Leaflet's equal the
  hashes Leaflet publishes for 1.9.4.
- Do not edit them. `.gitattributes` marks this folder `-text` so git never
  rewrites line endings.
- Leaflet's `images/` folder is not included: the map uses HTML markers only,
  no default pin and no layer switcher.
- React is the development build because that is what the page loaded. The
  production build would be smaller and faster; switching is a separate change.

## Updating a file

1. Download the new version from the package's CDN path into a scratch folder.
2. Check its hash against the publisher's (npm `dist.integrity`, the project's
   documented SRI hash, or a second CDN).
3. Copy it here under a name that carries the version, update `manifest.json`
   and `../index.html`, delete the old file.

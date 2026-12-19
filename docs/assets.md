# Artwork and Static Assets

Qurvynex's bundled artwork is original project content, owned by casjay and
released under the MIT License in `LICENSE.md`. The source SVG files are the
editable masters; PNG and ICO files are generated runtime variants embedded in
the server binary. Every item in the inventory below is covered by that license
and has no third-party source.

## Brand artwork

| Asset ID | Category and accents | Master file | Master format, size, bytes | License | Approval and QA |
|----------|----------------------|-------------|--------------------------|---------|-----------------|
| `qurvynex-mark` | App mark; cyan, electric blue, navy, small violet accent | `src/server/static/icons/qurvynex-mark.svg` | SVG, 1024×1024, 3211 bytes | MIT; `LICENSE.md` | Generated project artwork; not claimed as canonical or formally approved. SVG XML parsed and rendered; every raster size reviewed in a contact sheet and representative smallest, standard, maskable, and Apple sizes inspected individually. |
| `qurvynex-og` | Social card; cyan, electric blue, navy, white text, small violet accent | `src/server/static/images/qurvynex-og.svg` | SVG, 1200×630, 3349 bytes | MIT; `LICENSE.md` | Generated project artwork; not claimed as canonical or formally approved. SVG XML parsed and rendered; exact text checked at full size. |
| `qurvynex-splash` | iPhone splash; cyan, electric blue, navy | `src/server/static/splash/iphone-splash.svg` | SVG, 1179×2556, 2066 bytes | MIT; `LICENSE.md` | Generated project artwork; not claimed as canonical or formally approved. SVG XML parsed and rendered; both raster sizes inspected. |

## Runtime files

All byte counts below are encoded file sizes. PNG channels are decoded from the
final files (`srgba` means an alpha channel; `srgb` is opaque). Each PNG was
decoded and dimension-checked; the icon variants were inspected together in a
contact sheet, with the 16×16 and 32×32 favicons, 128×128 standard icon, and
512×512 maskable icon also viewed individually.

| File | Format | Dimensions | Channels | Bytes | QA result |
|------|--------|------------|----------|------:|------------|
| `src/server/static/favicon.ico` | ICO, 3 embedded PNG images | 16×16, 32×32, 48×48 | sRGBA | 15086 | Pass; all three embedded images decoded and inspected at favicon size. |
| `src/server/static/icons/favicon-16.png` | PNG | 16×16 | sRGBA | 816 | Pass; inspected at native size. |
| `src/server/static/icons/favicon-32.png` | PNG | 32×32 | sRGBA | 2132 | Pass; inspected at native size. |
| `src/server/static/icons/favicon-48.png` | PNG | 48×48 | sRGBA | 3886 | Pass; contact-sheet inspection. |
| `src/server/static/icons/icon-72.png` | PNG | 72×72 | sRGBA | 7517 | Pass; contact-sheet inspection. |
| `src/server/static/icons/icon-96.png` | PNG | 96×96 | sRGBA | 11579 | Pass; contact-sheet inspection. |
| `src/server/static/icons/icon-128.png` | PNG | 128×128 | sRGBA | 17861 | Pass; inspected at native size. |
| `src/server/static/icons/icon-144.png` | PNG | 144×144 | sRGBA | 21366 | Pass; contact-sheet inspection. |
| `src/server/static/icons/icon-152.png` | PNG | 152×152 | sRGBA | 23127 | Pass; contact-sheet inspection. |
| `src/server/static/icons/icon-180.png` | PNG | 180×180 | sRGBA | 29415 | Pass; contact-sheet inspection. |
| `src/server/static/icons/icon-192.png` | PNG | 192×192 | sRGBA | 32686 | Pass; contact-sheet inspection. |
| `src/server/static/icons/icon-384.png` | PNG | 384×384 | sRGBA | 96864 | Pass; contact-sheet inspection. |
| `src/server/static/icons/icon-512.png` | PNG | 512×512 | sRGBA | 145545 | Pass; inspected at native size. |
| `src/server/static/icons/icon-maskable-192.png` | PNG | 192×192 | sRGB | 29722 | Pass; contact-sheet inspection; opaque background and safe-area padding verified. |
| `src/server/static/icons/icon-maskable-512.png` | PNG | 512×512 | sRGB | 129770 | Pass; inspected at native size; opaque background and safe-area padding verified. |
| `src/server/static/icons/apple-touch-icon.png` | PNG | 180×180 | sRGBA | 29415 | Pass; contact-sheet inspection. |
| `src/server/static/images/qurvynex-og.png` | PNG | 1200×630 | sRGB | 136617 | Pass; inspected at full size; `CasjaysDev` and `Qurvynex` spelling and legibility checked. |
| `src/server/static/splash/iphone-1179x2556.png` | PNG | 1179×2556 | sRGB | 216166 | Pass; inspected at full size. |
| `src/server/static/splash/iphone-1284x2778.png` | PNG | 1284×2778 | sRGB | 429245 | Pass; inspected at full size. |

The favicon ICO contains 16×16, 32×32, and 48×48 images. Maskable icons use a
solid background and keep the mark within the safe area. `#071326` is also the
PWA manifest and browser theme color.

The default social-card PNG is served when `seo.og_image` is empty. An
operator-provided image overrides it. All generated runtime images are
committed and embedded; their generation does not require an external service.

No remote resources or external renderer dependencies are embedded in the SVG
masters. These are project-created assets; their inclusion does not claim
formal brand approval or canonical status outside this project.

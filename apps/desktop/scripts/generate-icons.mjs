/**
 * Generates the desktop app icons programmatically (no image editor, no
 * hand-checked-in binary blob that could be stale). Renders a clean shield
 * SVG to PNG via @resvg/resvg-js, then wraps the 256px PNG in an ICO
 * (PNG-in-ICO, valid per the ICO format) for the NSIS installer.
 *
 *   node apps/desktop/scripts/generate-icons.mjs
 *
 * Outputs:
 *   apps/desktop/static/icon.png   256x256  (window + taskbar)
 *   apps/desktop/static/tray.png   32x32   (tray)
 *   apps/desktop/build/icon.ico             (NSIS installer)
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Resvg } from '@resvg/resvg-js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, '..', '..'); // repo root
const staticDir = join(__dirname, '..', 'static');
const buildDir = join(__dirname, '..', 'build');
mkdirSync(staticDir, { recursive: true });
mkdirSync(buildDir, { recursive: true });

const shield = (accent) => `
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#1f6feb"/>
      <stop offset="1" stop-color="#0d4a8a"/>
    </linearGradient>
  </defs>
  <rect width="256" height="256" rx="48" fill="#0d1117"/>
  <path d="M128 36 L200 64 V132 C200 184 168 212 128 224 C88 212 56 184 56 132 V64 Z"
        fill="url(#g)" stroke="${accent}" stroke-width="6" stroke-linejoin="round"/>
  <path d="M96 132 L120 156 L168 100" fill="none" stroke="#ffffff" stroke-width="14"
        stroke-linecap="round" stroke-linejoin="round"/>
</svg>`;

function renderPng(svg, size) {
  const resvg = new Resvg(svg, { fitTo: { mode: 'width', value: size } });
  return resvg.render().asPng();
}

const iconPng = renderPng(shield('#58a6ff'), 256);
const trayPng = renderPng(shield('#58a6ff'), 32);
writeFileSync(join(staticDir, 'icon.png'), iconPng);
writeFileSync(join(staticDir, 'tray.png'), trayPng);

// ICO: ICONDIR (6 bytes) + 1 ICONDIRENTRY (16 bytes) + PNG bytes.
// width/height 0 means 256. bytesInRes = png length. imageOffset = 22.
function pngToIco(png) {
  const hdr = Buffer.alloc(6);
  hdr.writeUInt16LE(0, 0); // reserved
  hdr.writeUInt16LE(1, 2); // type = icon
  hdr.writeUInt16LE(1, 4); // count
  const entry = Buffer.alloc(16);
  entry.writeUInt8(0, 0);  // width 256
  entry.writeUInt8(0, 1);  // height 256
  entry.writeUInt8(0, 2);  // colors
  entry.writeUInt8(0, 3);  // reserved
  entry.writeUInt16LE(1, 4);  // planes
  entry.writeUInt16LE(32, 6); // bit count
  entry.writeUInt32LE(png.length, 8);  // bytes
  entry.writeUInt32LE(22, 12); // offset
  return Buffer.concat([hdr, entry, png]);
}
writeFileSync(join(buildDir, 'icon.ico'), pngToIco(iconPng));

console.log('icons written:', { icon: iconPng.length, tray: trayPng.length, ico: pngToIco(iconPng).length });
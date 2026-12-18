// Runs webcrack on one file: node webcrack_run.mjs <in.js> <out.js>
// Must be started with cwd = the skill's node/ folder so 'webcrack' resolves.
// webcrack only transforms the syntax tree; mangle/unpack are left off so the
// output stays one file whose identifiers still match the original.
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const [, , src, dst] = process.argv;
const require = createRequire(pathToFileURL(path.join(process.cwd(), 'x.js')));
const { webcrack } = await import(pathToFileURL(require.resolve('webcrack')).href);
const code = readFileSync(src, 'utf8');
let out;
try {
  out = await webcrack(code, { unpack: false, mangle: false, jsx: false });
} catch (e) {
  out = await webcrack(code, { unpack: false, mangle: false, jsx: false, deobfuscate: false });
}
writeFileSync(dst, out.code);

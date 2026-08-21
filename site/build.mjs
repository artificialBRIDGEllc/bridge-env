#!/usr/bin/env node
/**
 * Static build for bridgeenv.theartificialbridge.com.
 * Substitutes __PUBLIC_*__ placeholders from the environment into dist/index.html.
 * Run `bridge-env check --env production` first — this script assumes the contract is met.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SRC = path.dirname(fileURLToPath(import.meta.url)); // fileURL: correct on Windows too
const DIST = path.join(SRC, 'dist');
const contract = JSON.parse(fs.readFileSync(path.join(SRC, 'env.contract.json'), 'utf8'));

let html = fs.readFileSync(path.join(SRC, 'index.html'), 'utf8');
const missing = [];

for (const v of contract.vars) {
  const token = `__${v.name}__`;
  if (!html.includes(token)) continue;
  const val = process.env[v.name];
  if (!val) { missing.push(v.name); continue; }
  html = html.split(token).join(val);
}

if (missing.length) {
  console.error(`build failed — unset: ${missing.join(', ')}`);
  console.error('run: bridge-env sync --target vercel   (or set them locally)');
  process.exit(1);
}

fs.mkdirSync(DIST, { recursive: true });
fs.writeFileSync(path.join(DIST, 'index.html'), html);
fs.writeFileSync(path.join(DIST, 'robots.txt'), 'User-agent: *\nAllow: /\nSitemap: https://bridgeenv.theartificialbridge.com/sitemap.xml\n');
fs.writeFileSync(path.join(DIST, 'sitemap.xml'),
  '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>https://bridgeenv.theartificialbridge.com/</loc></url>\n</urlset>\n');
console.log(`built dist/ (${html.length} bytes)`);

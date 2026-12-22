'use strict';
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

const APP_URL = pathToFileURL(path.join(__dirname, '..', 'index.html')).href;

let browser;
const launch = async () => { browser = await chromium.launch(); };
const close  = async () => { await browser.close(); };

// Opens the tool with the terms already accepted. Page errors are collected in page.errors.
async function openApp() {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  page.errors = [];
  page.on('pageerror', e => page.errors.push(e.message));
  page.on('dialog', d => { page.errors.push('dialog: ' + d.message()); d.dismiss(); });
  await page.addInitScript(() => localStorage.setItem('nla_tos_agreed', '1.0'));
  await page.goto(APP_URL);
  return page;
}

const ready = () => document.getElementById('tabs').style.display === 'flex';

// files: { 'name.log': 'text' }. Names listed in gzip are stored gzip-compressed.
async function loadZip(page, files, { name = 'bundle.zip', gzip = [] } = {}) {
  await page.evaluate(async ({ files, name, gzip }) => {
    const zip = new JSZip();
    for (const [f, text] of Object.entries(files)) {
      const body = gzip.includes(f)
        ? await new Response(new Blob([text]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer()
        : text;
      zip.file(f, body);
    }
    await loadInput([new File([await zip.generateAsync({ type: 'uint8array' })], name)]);
  }, { files, name, gzip });
  await page.waitForFunction(ready);
}

// Runs an export function in the page and returns { name, html } of the downloaded file.
async function download(page, fn) {
  const [dl] = await Promise.all([page.waitForEvent('download'), page.evaluate(f => { window[f](); }, fn)]);
  const chunks = [];
  for await (const c of await dl.createReadStream()) chunks.push(c);
  return { name: dl.suggestedFilename(), html: Buffer.concat(chunks).toString('utf8') };
}

// One nsdebuglog line.
const ns = (ts, msg, level = 'info') => `${ts} stAgentSvc p1a2 t3b4 ${level} tunnel.cpp:10 nsTunnel ${msg}`;

const htmlEsc = t => t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

module.exports = { launch, close, openApp, loadZip, download, ns, htmlEsc };

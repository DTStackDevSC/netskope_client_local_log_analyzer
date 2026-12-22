'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { launch, close, openApp, loadZip, download, ns } = require('./helpers');

before(launch);
after(close);

const FILES = {
  'nsdebuglog.log': [
    ns('2026/12/03 10:00:00.000', 'Impersonated as user(1): ACMECORP\\jdoe'),
    ns('2026/12/03 10:00:01.000', 'Tunneling flow from addr: 10.20.30.40:55, process: chrome.exe to host: www.wikipedia.org, addr: 93.184.216.34:443 to nsProxy'),
    ns('2026/12/03 10:00:02.000', 'Tunneling flow from addr: 10.20.30.40:55, process: chrome.exe to host: wiki.acmecorp.com, addr: 203.0.113.9:443 to nsProxy'),
    ns('2026/12/03 10:00:03.000', 'Tunneling flow from addr: 10.20.30.40:55, process: chrome.exe to host: fileserver01, addr: 203.0.113.9:443 to nsProxy'),
    ns('2026/12/03 10:01:00.000', 'failed to initialize NSTunnel gateway-acmetenant.goskope.com user jane.roe@acmecorp.com from 10.20.30.40 mac 00-1A-2B-3C-4D-5E v6 2001:db8::15', 'error'),
    ns('2026/12/03 10:01:01.000', 'failed to initialize NSTunnel C:\\Users\\John Smith\\AppData\\x.log host LAPTOP-7QX addon-acmetenant.goskope.com id 6f9619ff-8b86-d011-b42d-00c04fc964ff', 'error'),
    ns('2026/12/03 10:01:02.000', 'failed to initialize NSTunnel ' + 'x'.repeat(65) + ' jdoe@acmecorp.com 10.20.30.40', 'error'),
    ns('2026/12/03 10:01:03.000', 'FailClosed flow dropped S-1-5-21-111-222-333-1001 ACMECORP\\bsmith gateway-iad2.goskope.com', 'error'),
  ].join('\n'),
  'npadebuglog.log': [
    '[LAPTOP-7QX:2026-12-03 10:02:00.000 +00:00] t1 [info] a.cpp:1:f():0x11 SRP version 1 built for user [jdoe@acmecorp.com]',
    '[LAPTOP-7QX:2026-12-03 10:02:01.000 +00:00] t1 [info] a.cpp:1:f():0x11 Adding Host Rule Policy Name: Payroll access App Name: [Payroll ERP] erp.hq.local:tcp:443 Action: allow',
  ].join('\n'),
  'SystemInfo.log': 'Host Name:                 LAPTOP-7QX\nOS Name:                   Microsoft Windows 11 Enterprise\nOS Version:                10.0.22631\nPrimary Dns Suffix . . . : hq.acmecorp.com\n',
  'nsconfig.json': JSON.stringify({
    tenantHostname: 'acmetenant.goskope.com', tenantId: '48151', userEmail: 'jdoe@acmecorp.com',
    clientConfig: { configurationName: 'Acmecorp laptops' },
    cache: { last_connected_from_private_ip: '10.20.30.40', device: { hostname: 'LAPTOP-7QX', os: 'Windows', serial_num: 'SN-99-ABC', ns_version: '126.0.0.205' } },
  }),
};
const SECRETS = [/jdoe/i, /jane/i, /roe@/i, /bsmith/i, /john|smith/i, /laptop-7qx/i, /acme/i, /48151/, /10\.20\.30\.40/, /203\.0\.113/, /93\.184/,
  /2001:db8/i, /00-1a-2b/i, /SN-99/, /fileserver01/, /payroll/i, /hq\.local/, /6f9619ff/i, /S-1-5-21/, /10\.20\.3/];

async function loaded() {
  const page = await openApp();
  await loadZip(page, FILES, { name: 'LAPTOP-7QX-jdoe@acmecorp.com.zip' });
  return page;
}
const textOf = (page, html) => page.evaluate(h => new DOMParser().parseFromString(h, 'text/html').body.textContent, html);

test('both reports hide identifying data when the option is ticked', async () => {
  const page = await loaded();
  await page.locator('#anon-export .anon-toggle').check();
  assert.ok(await page.locator('#tab-findings .anon-toggle, .anon-toggle >> nth=1').first().isChecked(), 'both checkboxes stay in sync');
  for (const fn of ['exportReport', 'downloadReport']) {
    const { html, name } = await download(page, fn);
    for (const re of SECRETS) {
      const m = html.match(new RegExp('.{0,60}(?:' + re.source + ').{0,30}', re.flags));
      assert.equal(m && m[0], null, `${fn} leaks ${re}`);
      assert.doesNotMatch(name, re);
    }
    assert.doesNotMatch(html, /[\u{F0000}-\u{FFFFD}]/u, 'unresolved placeholder');
    assert.match(html, /Anonymized report/);
  }
  assert.deepEqual(page.errors, []);
  await page.close();
});

test('aliases are consistent and the report stays readable', async () => {
  const page = await loaded();
  await page.evaluate(() => setAnonymize(true));
  const full = await textOf(page, (await download(page, 'exportReport')).html);
  const again = await textOf(page, (await download(page, 'exportReport')).html);
  const strip = t => t.replace(/Generated [\d\- :]+/, '');
  assert.equal(strip(full), strip(again), 'same aliases on every export');
  assert.match(full, /Diagnostic analysis of equipo-1 .*user usuario-1/);
  assert.match(full, /Tenant Host\s*tenant-1\.goskope\.com/);
  assert.match(full, /gateway-tenant-1\.goskope\.com/);
  assert.match(full, /C:\\Users\\usuario-3\\AppData/);
  // Useful, non-identifying content survives
  for (const keep of ['www.wikipedia.org', 'chrome.exe', '126.0.0.205', '10.0.22631', 'Microsoft Windows 11 Enterprise', 'FailClose — connections blocked']) {
    assert.ok(full.includes(keep), `should keep ${keep}`);
  }
  const t = await page.evaluate(() => {
    const a = activeAnonymizer();
    return {
      forms: ['jdoe', 'JDOE@acmecorp.com', 'jdoe%40acmecorp.com', 'C:\\Users\\jdoe\\x', '/Users/jdoe/x'].map(a.text),
      nb: a.text('login ACMECORP\\jdoe ok'), pop: a.text('gateway-iad2.goskope.com'), loop: a.text('127.0.0.1:80'), time: a.text('2026/12/03 10:00:00.000'),
    };
  });
  assert.deepEqual(t.forms, ['usuario-1', 'usuario-1', 'usuario-1', 'C:\\Users\\usuario-1\\x', '/Users/usuario-1/x']);
  assert.match(t.nb, /^login dominio-\d+\\usuario-1 ok$/);
  assert.equal(t.pop, 'gateway-iad2.goskope.com');
  assert.equal(t.loop, '127.0.0.1:80');
  assert.equal(t.time, '2026/12/03 10:00:00.000');
  await page.close();
});

test('exports are unchanged when the option is off, and it resets with the bundle', async () => {
  const page = await loaded();
  const { html, name } = await download(page, 'exportReport');
  assert.match(html, /jdoe@acmecorp\.com/);
  assert.doesNotMatch(html, /Anonymized report/);
  assert.match(name, /LAPTOP-7QX/);
  await page.evaluate(() => { setAnonymize(true); clearData(); });
  assert.equal(await page.locator('#anon-export .anon-toggle').isChecked(), false);
  await page.close();
});

test('works with a loose log, without config files', async () => {
  const page = await openApp();
  await page.evaluate(async text => { await loadInput([new File([text], 'nsdebuglog.log')]); }, FILES['nsdebuglog.log']);
  await page.waitForFunction(() => document.getElementById('tabs').style.display === 'flex');
  await page.evaluate(() => setAnonymize(true));
  for (const fn of ['exportReport', 'downloadReport']) {
    const { html } = await download(page, fn);
    for (const re of SECRETS) assert.doesNotMatch(html, re, `${fn} leaks ${re}`);
  }
  await page.close();
});

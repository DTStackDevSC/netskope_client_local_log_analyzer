'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { launch, close, openApp, loadZip, download, ns } = require('./helpers');

before(launch);
after(close);

test('Export Report lists every finding shown in the Findings tab', async () => {
  const page = await openApp();
  await loadZip(page, {
    'nsdebuglog.log': [
      ns('2026/12/03 12:00:00.000', 'failed to initialize NSTunnel', 'error'),
      ns('2026/12/03 12:00:01.000', 'FailClosed flow dropped', 'error'),
      ns('2026/12/03 12:00:02.000', 'self signed certificate in certificate chain', 'error'),
    ].join('\n'),
    'SystemInfo.log': 'Host Name:                 PC-REAL\nOS Name:                   Windows 11\n',
  });
  // App conflicts come from the installed applications list
  const titles = await page.evaluate(() => {
    state.appInfo = { apps: [], vpnClients: [{ name: 'Zscaler', version: '4', vpnLabel: 'Zscaler', risk: 'high' }] };
    return detectFindings().map(f => f.title);
  });
  assert.ok(titles.includes('FailClose — connections blocked'));
  assert.ok(titles.some(t => t.startsWith('SASE conflict')));
  const { html, name } = await download(page, 'exportReport');
  const text = await page.evaluate(h => new DOMParser().parseFromString(h, 'text/html').body.textContent, html);
  for (const t of titles) assert.ok(text.includes(t), `missing in report: ${t}`);
  assert.ok(text.includes('PC-REAL'), 'hostname falls back to SystemInfo.log');
  assert.match(name, /PC-REAL/);
  assert.deepEqual(page.errors, []);
  await page.close();
});

test('log content and file names cannot inject code', async () => {
  const page = await openApp();
  // Breaks out of attributes, single-quoted JS strings and HTML text
  const X = `x');window.PWN=1;('"><x-pwn>`;
  await loadZip(page, {
    'nsdebuglog.log': [
      ns('2026/12/03 11:00:00.000', `Tunneling flow from addr: 10.0.0.1:55, process: a${X}.exe to host: h${X}, addr: 2.2.2.2:443 to nsProxy`),
      ns('2026/12/03 11:00:01.000', `Bypassing connection from process: b${X} to host: i${X}, Port: 443`),
      ns('2026/12/03 11:00:02.000', `tunnel disconnected reason: ${X}`, 'error'),
      ns('2026/12/03 11:01:00.000', `Pops fetched begin egress_ip:${X}`),
      ns('2026/12/03 11:01:01.000', `post client rtt pop:US-${X} ip:${X} rtt:20`),
      ns('2026/12/03 11:01:02.000', `gslbConnect() connecting to pop: US-${X}`),
      ns('2026/12/03 11:01:03.000', `Tunnel established to gateway: ${X}, pop: US-${X}, assigned ip: ${X}`),
      ns('2026/12/03 11:02:00.000', `Impersonated as user(1): u${X}`),
      ns('2026/12/03 11:03:00.000', `failed to initialize NSTunnel ${X}`, 'error'),
    ].join('\n'),
    'npadebuglog.log': [
      `[H${X}:2026-12-03 11:00:00.000 +00:00] t1 [info] a.cpp:1:f():0x11 SRP version 1 built user [${X}]`,
      `[H:2026-12-03 11:00:01.000 +00:00] t1 [info] a.cpp:1:f():0x11 Adding Host Rule Policy Name: ${X} App Name: [${X}] ho.st:tcp:443 Action: allow`,
      `[H:2026-12-03 11:00:02.000 +00:00] t1 [info] a.cpp:1:f():0x11 Adding NPA tunnel remote IP:Port = 1.2.3.4:443`,
    ].join('\n'),
    'SystemInfo.log': `Host Name: PC${X}\nOS Name: ${X}\nOS Version: ${X}\nTime Zone: ${X}\n`,
    'nsconfig.json': JSON.stringify({
      tenantHostname: X, tenantId: X, orgKey: X, userEmail: X, tunnelInfo: { gateway: X, gatewayName: X, status: X },
      clientConfig: { configurationName: X, protocol: X },
      cache: { device: { hostname: X, os: X, os_version: X, make: X, model: X, serial_num: X, ns_version: X } },
    }),
    'nssteering.json': JSON.stringify({ steering_config_name: X, traffic_mode: X }),
    [`${X.replace(/[/]/g, '')}.pcap`]: 'not a pcap',
  }, { name: `${X}.zip` });

  await page.evaluate(async () => {
    const tick = () => new Promise(r => setTimeout(r, 30));
    const tabs = [...document.querySelectorAll('.tab[data-tab]')].map(t => t.dataset.tab);
    if (!tabs.length) throw new Error('no tabs found');
    for (const t of tabs) {
      setActiveTab(t); await tick();
      // Click everything built from log data
      for (const el of document.querySelectorAll('[data-arg],[data-filename],.fl-gi,.fl-node-g,tr[onclick]')) {
        el.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      }
      await tick();
    }
    _tlEvArr.forEach((_, i) => { tlTipShow({ clientX: 9, clientY: 9, stopPropagation() {} }, i); if (document.querySelector('x-pwn')) window.PWN = 'timeline'; });
  });
  assert.equal(await page.evaluate(() => window.PWN), undefined, 'injected code ran');
  assert.deepEqual(await page.evaluate(() => [...document.querySelectorAll('x-pwn')].map(e => (e.closest('[id]') || {}).id)), [], 'injected markup found');
  for (const fn of ['exportReport', 'downloadReport']) {
    const { html } = await download(page, fn);
    assert.ok(!html.includes('<x-pwn>'), `${fn} contains injected markup`);
  }
  await page.close();
});

test('the page cannot send data over the network', async () => {
  const page = await openApp();
  const blocked = await page.evaluate(async () => {
    const hits = [];
    document.addEventListener('securitypolicyviolation', e => hits.push(e.effectiveDirective));
    await fetch('https://example.com/').catch(() => {});
    const img = new Image(); img.src = 'https://example.com/x.png';
    await new Promise(r => setTimeout(r, 200));
    return hits;
  });
  assert.ok(blocked.includes('connect-src') && blocked.includes('img-src'), String(blocked));
  await page.close();
});

test('timeline: up/down events are not confused', async () => {
  const page = await openApp();
  const labels = msg => page.evaluate(msg => TL_PATTERNS.filter(p => p.test({ msg })).map(p => p.id), msg);
  const has = async (msg, yes, no) => {
    const got = await labels(msg);
    for (const id of yes) assert.ok(got.includes(id), `"${msg}" should be ${id}, got ${got}`);
    for (const id of no)  assert.ok(!got.includes(id), `"${msg}" should not be ${id}`);
  };
  await has('nsConn disconnected from gateway', ['tunnel-down'], ['tunnel-up']);
  await has('nsConn connected to gateway 1.2.3.4', ['tunnel-up'], ['tunnel-down']);
  await has('Tunnel connection established', ['tunnel-up'], ['tunnel-down']);
  await has('tunnel config update received', [], ['tunnel-up']);
  await has('bwan client disconnected', ['bwan-down'], ['bwan-up']);
  await has('bwan client connected hub: h1.example', ['bwan-up'], ['bwan-down']);
  await has('bwan failed to connect to hub', [], ['bwan-up']);
  await has('prelogon tunnel disconnected', ['prelogon-down'], ['prelogon-up']);
  await has('NPA Tunnel is connected', ['npa-up'], ['npa-down']);
  await has('NPA Tunnel is disconnected', ['npa-down'], ['npa-up']);
  await has('FailClose deactivated', ['failclose-off'], ['failclose-on']);
  await has('FailClose activated', ['failclose-on'], ['failclose-off']);
  await has('device cert is invalid', ['posture-fail'], ['posture-pass']);
  await has('device cert is valid', ['posture-pass'], ['posture-fail']);
  await page.close();
});

const npa = (ts, msg) => `[PC:${ts}] t1 [info] a.cpp:1:f():0x11 ${msg}`;
const merged = page => page.evaluate(() => buildGlobalLogIndex().map(r => r.msg.trim()));

test('NPA offsets are applied when merging logs', async () => {
  const page = await openApp();
  await loadZip(page, {
    'nsdebuglog.log': [ns('2026/12/03 10:00:00.000', 'A'), ns('2026/12/03 11:00:00.000', 'C')].join('\n'),
    'npadebuglog.log': [npa('2026-12-03 05:30:00.000 -05:00', 'B'), npa('2026-12-03 06:01:00.000 -05:00', 'D')].join('\n'),
  });
  assert.deepEqual(await merged(page), ['A', 'B', 'C', 'D']);
  assert.deepEqual(await page.evaluate(() => state.logTimeRange), { first: '2026/12/03 10:00:00', last: '2026/12/03 11:01:00' });
  await page.close();
});

test('NPA timestamps are left alone when nsdebuglog is clearly in local time', async () => {
  const page = await openApp();
  await loadZip(page, {
    'nsdebuglog.log': [ns('2026/12/03 05:00:00.000', 'A'), ns('2026/12/03 06:00:00.000', 'C')].join('\n'),
    'npadebuglog.log': [npa('2026-12-03 05:30:00.000 -05:00', 'B'), npa('2026-12-03 06:01:00.000 -05:00', 'D')].join('\n'),
  });
  assert.deepEqual(await merged(page), ['A', 'B', 'C', 'D']);
  await page.close();
});

test('all rotated logs in the ZIP are read, in order, with a correct date range', async () => {
  const page = await openApp();
  await loadZip(page, {
    'logs/nsdebuglog.10.log': ns('2026/11/20 10:00:00.000', 'failed to initialize NSTunnel', 'error'),
    'logs/nsdebuglog.2.log.gz': ns('2026/12/01 10:00:00.000', 'two'),
    'logs/nsdebuglog.1.log': ns('2026/12/02 10:00:00.000', 'one'),
    'logs/nsdebuglog.log': ns('2026/12/03 10:00:00.000', 'zero'),
    // One NPA session that starts in the rotated file and ends in the current one
    'logs/npadebuglog.log': npa('2026-12-03 09:00:00.000 +00:00', 'NPA Tunnel is disconnected'),
    'logs/npadebuglog.1.log': npa('2026-12-03 08:00:00.000 +00:00', 'Adding NPA tunnel remote IP:Port = 1.2.3.4:443'),
  }, { gzip: ['logs/nsdebuglog.2.log.gz'] });
  const r = await page.evaluate(() => ({
    files: Object.keys(state.parsedLogs), range: state.logTimeRange,
    finding: detectFindings().find(f => f.id === 'tunnel-init-fail')?.examples[0].file,
    sessions: state.npa.sessions.map(s => s.duration),
  }));
  assert.deepEqual(r.files.filter(f => /^nsdebug/.test(f)), ['nsdebuglog.log', 'nsdebuglog.1.log', 'nsdebuglog.2.log', 'nsdebuglog.10.log']);
  assert.deepEqual(r.range, { first: '2026/11/20 10:00:00', last: '2026/12/03 10:00:00' });
  assert.equal(r.finding, 'nsdebuglog.10.log');
  assert.deepEqual(r.sessions, [3600000]);
  await page.close();
});

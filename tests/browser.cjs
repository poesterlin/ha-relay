// Run only against the isolated demo stack.
const { chromium } = require('playwright');
const { readFileSync } = require('node:fs');
const assert = require('node:assert/strict');

(async () => {
  const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH});
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(9000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    const port = Number(process.env.RELAY_TEST_PORT || 8787);
    await page.setViewportSize({width: 375,height: 800});
    await page.goto('http://127.0.0.1:' + port);
    await page.fill('#secret', readFileSync('secrets/demo-admin', 'utf8').trim());
    await page.click('#login button');
    await page.waitForSelector('#demo');
    const click = name => page.getByRole('button',{name, exact:true}).click();
    await click('+ New client');
    const name = 'Weather ' + Date.now();
    await page.fill('#fields input', name);
    await page.selectOption('#fields select','learn');
    await page.click('#submit');
    let token = await page.locator('input[readonly]').inputValue();
    const send = async expected => {
      const result = await fetch('http://127.0.0.1:' + (port+1) + '/api/states/sensor.outdoor', {
        method: 'POST', headers: { Authorization: 'Bearer ' + token },
        body: JSON.stringify({state: 16})
      });
      assert.equal(result.status, expected);
    };
    await page.click('#submit');
    await page.getByRole('heading',{name}).waitFor();
    await send(403);
    await send(403);
    await page.getByText(/2 requests/).waitFor();
    assert.equal(await page.locator('article').count(),1);
    assert.equal(await page.evaluate(() => document.body.scrollWidth),375);
    await click('Allow');
    await click('Allow action');
    await click('Lock in rules (1)');
    await click('Lock client');
    await page.getByText('Locked',{exact:true}).waitFor();
    await send(200);
    const blocked = await fetch('http://127.0.0.1:' + (port+1) + '/api/', {
      headers: {Authorization:'Bearer '+token}
    });
    assert.equal(blocked.status,403);
    await click('Settings');
    await click('Rotate token');
    await click('Replace token');
    const rotated = await page.locator('input[readonly]').inputValue();
    await send(401);
    token = rotated;
    await send(200);
    await click('Done');
    await click('Settings');
    await click('Rename');
    await page.fill('#fields input','New '+name);
    await click('Save name');
    await page.getByRole('heading',{name:'New '+name}).waitFor();
    await click('Revoke token');
    await click('Revoke client');
    await page.waitForSelector('dialog', {state:'hidden'});
    await send(401);
    await page.click('#logout');
    assert.deepEqual(errors, []);
    console.log('Browser lifecycle passed');
  } finally {
    await browser.close();
  }
})();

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
    await click('Add');
    const name = 'Weather ' + Date.now();
    await page.fill('#fields input', name);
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
    const toggle = page.getByRole('switch',{name:'Allow: Update outdoor'});
    await toggle.waitFor();
    assert.equal(await page.locator('.list .row').count(),1);
    await click('Update outdoor');
    assert.equal(await page.locator('.history p').count(),2);
    await click('Close');
    assert.equal(await page.evaluate(() => document.body.scrollWidth),375);
    const checked = async value => {
      await page.locator('[role=switch][aria-checked=' + value + ']').waitFor();
    };
    await toggle.click();
    await click('Cancel');
    await checked(false);
    await toggle.click();
    await click('Allow');
    await checked(true);
    await send(200);
    await toggle.click();
    await checked(false);
    await send(403);
    await toggle.click();
    await click('Allow');
    await checked(true);
    await send(200);
    const blocked = await fetch('http://127.0.0.1:' + (port+1) + '/api/', {
      headers: {Authorization:'Bearer '+token}
    });
    assert.equal(blocked.status,403);
    await click('Client options');
    await click('Replace token');
    await click('Replace');
    const rotated = await page.locator('input[readonly]').inputValue();
    await send(401);
    token = rotated;
    await send(200);
    await click('Done');
    await click('Client options');
    await click('Rename');
    await page.fill('#fields input','New '+name);
    await click('Save');
    await page.getByRole('heading',{name:'New '+name}).waitFor();
    await click('Client options');
    await click('Start learning');
    await click('Start');
    await page.getByText(/Sensor reads pass until/).waitFor();
    const read = async (path,expected) => {
      const r = await fetch('http://127.0.0.1:' + (port+1) + path, {headers:{Authorization:'Bearer '+token}});
      assert.equal(r.status,expected,path);
    };
    await read('/api/states/sensor.outdoor',200);
    await click('Stop');
    await page.getByText(/Sensor reads pass until/).waitFor({state:'detached'});
    await read('/api/states/sensor.outdoor',403);
    await read('/api/states',400);
    await page.getByText('1 unsupported request blocked').waitFor();
    await click('Client options');
    await click('Add permission');
    await page.selectOption('#fields select','read');
    await page.fill('#fields input','sensor.outdoor');
    await click('Allow');
    await page.waitForSelector('dialog', {state:'hidden'});
    await read('/api/states/sensor.outdoor',200);
    await click('Read outdoor');
    await click('Forget this choice');
    await page.waitForSelector('dialog', {state:'hidden'});
    await read('/api/states/sensor.outdoor',403);
    if (process.env.SHOTS) {
      await page.waitForTimeout(3500);
      await page.screenshot({path:process.env.SHOTS+'/client.png'});
      await click('Read outdoor');
      await page.screenshot({path:process.env.SHOTS+'/detail.png'});
      await click('Close');
      await click('Client options');
      await page.screenshot({path:process.env.SHOTS+'/menu.png'});
      await click('Close');
      await click('All clients');
      await page.screenshot({path:process.env.SHOTS+'/clients.png'});
      await page.getByRole('button',{name:'New '+name}).click();
    }
    await click('Client options');
    await click('Remove client');
    await click('Remove');
    await page.waitForSelector('dialog', {state:'hidden'});
    await send(401);
    await page.click('#logout');
    assert.deepEqual(errors, []);
    console.log('Browser lifecycle passed');
  } finally {
    await browser.close();
  }
})();

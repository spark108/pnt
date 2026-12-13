const assert = require('node:assert/strict');
const { chromium } = require('playwright');

async function checkStorage(url) {
  const browser = await chromium.launch({ channel: process.env.PNT_BROWSER_CHANNEL || 'chrome' });
  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      httpCredentials: { username: 'admin', password: 'web-test-password' },
      viewport: { width: 1280, height: 900 }
    });
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(url + '/storage');
    const state = await (await page.request.get(url + '/api/state')).json();
    const dialog = page.getByRole('dialog');
    const confirm = name => dialog.getByRole('button', { name, exact: true }).click();
    const chooseTarget = async id => {
      await page.locator('#target-toggle').click();
      await page.locator('#target-menu [data-id="' + id + '"]').click();
    };

    await page.locator('.storage-grid').getByRole('heading', { name: 'system', exact: true }).waitFor();
    const name = 'web-browser-area-' + Date.now();
    await page.getByRole('button', { name: 'Создать область', exact: true }).click();
    await dialog.getByLabel('Имя области').fill(name);
    await dialog.locator('[name="storage-policy"]').selectOption('protected');
    await confirm('Создать');
    await page.getByRole('heading', { name, exact: true }).waitFor();
    await page.getByRole('button', { name: 'Удалить область', exact: true }).click();
    await confirm('Удалить');
    await page.waitForURL(url + '/storage');
    await page.locator('.storage-grid').getByRole('heading', { name: 'general', exact: true }).waitFor();

    await page.evaluate(() => { window.storageBrowserMarker = true; });
    await chooseTarget(state.self);
    await page.waitForURL(url + '/node/' + state.self + '/storage');
    await page.getByRole('heading', { name: 'Том по умолчанию', exact: true }).waitFor();
    await page.getByRole('link', { name: 'Блоки', exact: true }).first().click();
    await page.getByRole('heading', { name: 'Локальные блоки', exact: true }).waitFor();
    const areaFilter = page.locator('[name="storage-area-filter"]');
    await areaFilter.selectOption({ label: 'general' });
    const general = await areaFilter.inputValue();
    await page.waitForFunction(area => document.querySelector('[name="storage-area-filter"]')?.value === area &&
      document.querySelectorAll('.storage-block').length === 1, general);
    await page.getByRole('button', { name: /^Открыть блок / }).click();
    await dialog.getByText(/^\/acp-block\.txt(?: · |$)/).waitFor();
    await dialog.locator('.modal-footer').getByRole('button', { name: 'Закрыть', exact: true }).click();
    await dialog.waitFor({ state: 'hidden' });
    await page.setViewportSize({ width: 390, height: 840 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'Storage overflows on mobile');
    await chooseTarget('');
    await page.waitForURL(url + '/storage');
    assert(await page.evaluate(() => window.storageBrowserMarker), 'Changing the target reloaded the app');

    const shellArea = title => page.locator('.storage-grid .card').filter({
      has: page.getByRole('heading', { name: title, exact: true })
    });
    await shellArea('web-browser-trash').getByRole('link', { name: 'Открыть', exact: true }).click();
    await page.getByRole('link', { name: 'Корзина', exact: true }).click();
    await page.waitForURL(/\/storage\/area\/[^/]+\/trash$/);
    await page.getByRole('heading', { name: 'Корзина', exact: true }).waitFor();
    const trashItem = path => page.locator('.storage-trash-row').filter({ hasText: path });
    await trashItem('/restore.txt').getByRole('button', { name: 'Восстановить', exact: true }).click();
    await dialog.getByLabel('Путь восстановления').fill('/recovered.txt');
    await confirm('Восстановить');
    await dialog.waitFor({ state: 'hidden' });
    await trashItem('/restore.txt').waitFor({ state: 'detached' });
    await page.getByText('Запись восстановлена.', { exact: true }).waitFor();
    await trashItem('/purge.txt').getByRole('button', { name: 'Удалить навсегда', exact: true }).click();
    await confirm('Удалить навсегда');
    await dialog.waitFor({ state: 'hidden' });
    await trashItem('/purge.txt').waitFor({ state: 'detached' });
    await page.getByRole('button', { name: 'Очистить корзину', exact: true }).click();
    await confirm('Очистить');
    await dialog.waitFor({ state: 'hidden' });
    await page.getByText('Корзина пуста.', { exact: true }).waitFor();
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'Storage trash overflows on mobile');
    assert(await page.evaluate(() => window.storageBrowserMarker), 'Opening Storage trash reloaded the app');
    assert.deepEqual(errors, []);
    console.log('PASS: Storage areas, scoped volumes, real block details, trash actions and mobile layout.');
  } finally {
    await browser.close();
  }
}

checkStorage(process.argv[2]).catch(error => {
  console.error(error);
  process.exitCode = 1;
});

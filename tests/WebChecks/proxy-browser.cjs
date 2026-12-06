const { chromium } = require('playwright');
const assert = require('node:assert/strict');

async function checkProxyPanel(url) {
  const browser = await chromium.launch({ channel: process.env.PNT_BROWSER_CHANNEL || 'chrome' });
  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      httpCredentials: { username: 'admin', password: 'web-test-password' },
      viewport: { width: 1280, height: 840 },
    });
    await context.route('**/*', route => new URL(route.request().url()).origin === new URL(url).origin
      ? route.continue() : route.abort());
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.addInitScript(() => localStorage.setItem('pnt.mapSurface', 'local'));
    await page.goto(url);
    await page.locator('#drawer-toggle').click();
    await page.getByRole('link', { name: 'Прокси', exact: true }).click();
    await page.getByText('Правил пока нет.').waitFor();

    const toggle = page.getByRole('switch', { name: 'Проксирование' });
    assert.equal(await toggle.getAttribute('aria-checked'), 'false');
    await toggle.click();
    await page.getByText('· Активно 0 из 0').waitFor();
    await toggle.click();
    await page.getByText('Выключено', { exact: true }).waitFor();

    const add = page.getByRole('button', { name: 'Добавить правило' });
    await add.click();
    const dialog = page.getByRole('dialog');
    await dialog.getByRole('heading', { name: 'Новое правило' }).waitFor();
    const destination = dialog.getByLabel('Назначение');
    await destination.fill('www.*.example.org');
    await dialog.getByLabel('Узел выхода').selectOption('bbbbbbbbbbbbbbbb');
    const save = dialog.getByRole('button', { name: 'Добавить', exact: true });
    await save.click();
    await dialog.getByRole('alert').waitFor();
    assert.equal(await destination.inputValue(), 'www.*.example.org');
    await destination.fill('*.example.org');
    await save.click();
    await dialog.waitFor({ state: 'hidden' });

    const rules = page.locator('.rules li');
    const frankfurt = rules.filter({ hasText: 'Через Frankfurt' });
    const london = rules.filter({ hasText: 'Через London' });
    const up = row => row.getByRole('button', { name: /^Поднять приоритет/ });
    const down = row => row.getByRole('button', { name: /^Опустить приоритет/ });
    await frankfurt.getByText('Через Frankfurt · Приоритет 1').waitFor();
    assert(await up(frankfurt).isDisabled() && await down(frankfurt).isDisabled());

    await add.click();
    await destination.fill('*.example.org');
    await dialog.getByLabel('Узел выхода').selectOption('cccccccccccccccc');
    await save.click();
    await london.getByText('Через London · Приоритет 2').waitFor();
    assert(await up(frankfurt).isDisabled() && await down(london).isDisabled());
    await up(london).click();
    await rules.first().getByText('Через London · Приоритет 1').waitFor();
    await frankfurt.getByText('Через Frankfurt · Приоритет 2').waitFor();
    assert(await up(london).isDisabled() && await down(frankfurt).isDisabled());

    const remove = frankfurt.getByRole('button', { name: /^Удалить выход/ });
    await remove.waitFor();
    await page.screenshot({ path: '.test-data/proxy-desktop.png' });
    await toggle.click();
    await page.getByRole('status').filter({ hasText: 'Ошибка запуска' }).waitFor();
    await toggle.click();
    await page.getByText('Выключено', { exact: true }).waitFor();
    await remove.click();
    await dialog.getByRole('button', { name: 'Отмена' }).click();
    await dialog.waitFor({ state: 'hidden' });
    await remove.waitFor();

    await page.setViewportSize({ width: 360, height: 780 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await down(london).click();
    await rules.first().getByText('Через Frankfurt · Приоритет 1').waitFor();
    await london.getByText('Через London · Приоритет 2').waitFor();
    await add.click();
    await dialog.getByRole('heading', { name: 'Новое правило' }).waitFor();
    await page.screenshot({ path: '.test-data/proxy-mobile-dialog.png' });
    await page.keyboard.press('Escape');
    await dialog.waitFor({ state: 'hidden' });
    await remove.click();
    await dialog.getByRole('heading', { name: 'Удалить правило?' }).waitFor();
    assert(await dialog.evaluate(element => element.getBoundingClientRect().width <= innerWidth));
    await dialog.getByRole('button', { name: 'Удалить', exact: true }).click();
    await london.getByText('Через London · Приоритет 1').waitFor();
    await london.getByRole('button', { name: /^Удалить выход/ }).click();
    await dialog.getByRole('button', { name: 'Удалить', exact: true }).click();
    await page.getByText('Правил пока нет.').waitFor();
    await page.getByRole('link', { name: 'К глобусу' }).click();
    await page.locator('#graph').waitFor();
    assert.deepEqual(errors, []);
    console.log('PASS: proxy navigation, status, rule validation, add, priority controls, disable, confirmed removal and mobile layout.');
  } finally {
    await browser.close();
  }
}

checkProxyPanel(process.argv[2]).catch(error => {
  console.error(error);
  process.exitCode = 1;
});

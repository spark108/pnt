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

    const groups = page.getByRole('region', { name: 'Группы прокси' });
    await groups.getByRole('button', { name: 'Создать группу' }).click();
    await dialog.getByLabel('Имя группы').fill('Рабочие ресурсы');
    await dialog.getByRole('button', { name: 'Создать', exact: true }).click();
    const group = groups.locator('.proxy-group').filter({ hasText: 'Рабочие ресурсы' });
    await group.locator('summary').click();
    await group.getByRole('button', { name: 'Добавить адреса' }).click();
    await dialog.getByLabel('Адреса группы').fill('godish.ru,127.0.0.1');
    await save.click();
    await dialog.getByRole('alert').waitFor();
    await dialog.getByLabel('Адреса группы').fill('92.12.21.0/24,godish.ru,*.adm.ru');
    await save.click();
    await group.getByText('*.adm.ru', { exact: true }).waitFor();
    await group.getByText('92.12.21.0/24', { exact: true }).waitFor();
    await group.getByText('godish.ru', { exact: true }).waitFor();

    async function assign(exit, targetId) {
      await group.getByRole('button', { name: 'Назначить на узел' }).click();
      const targetField = dialog.getByLabel('Узел применения');
      assert.equal(await targetField.inputValue(), '');
      if (targetId) {
        await targetField.selectOption(targetId);
        assert.equal(await dialog.getByLabel('Узел выхода').locator('option[value="' + targetId + '"]').count(), 0);
      }
      await dialog.getByLabel('Узел выхода').selectOption(exit);
      const submitted = page.waitForRequest(req => new URL(req.url()).pathname === '/api/proxy/groups/nodes' && req.method() === 'POST');
      await dialog.getByRole('button', { name: 'Назначить', exact: true }).click();
      assert.deepEqual((await submitted).postDataJSON(), targetId ? { target: targetId, exit } : { exit });
      await dialog.waitFor({ state: 'hidden' });
    }
    await assign('bbbbbbbbbbbbbbbb');
    await group.getByRole('heading', { name: 'Amsterdam' }).waitFor();
    await assign('cccccccccccccccc', 'bbbbbbbbbbbbbbbb');
    await assign('dddddddddddddddd', 'bbbbbbbbbbbbbbbb');
    const target = group.locator('.group-target').filter({ has: page.getByRole('heading', { name: 'Frankfurt' }) });
    await target.getByRole('heading', { name: 'Frankfurt' }).waitFor();
    await target.getByRole('button', { name: 'Поднять приоритет NAT node для узла Frankfurt' }).click();
    await target.getByRole('listitem').first().getByText('Через NAT node').waitFor();
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.screenshot({ path: '.test-data/proxy-groups-mobile.png' });
    await page.setViewportSize({ width: 1280, height: 840 });
    await page.screenshot({ path: '.test-data/proxy-groups-desktop.png' });

    await group.getByRole('button', { name: 'Снять назначение через NAT node для узла Frankfurt' }).click();
    await dialog.getByRole('button', { name: 'Снять', exact: true }).click();
    await target.getByText('Через NAT node').waitFor({ state: 'detached' });
    await group.getByRole('button', { name: 'Удалить адрес godish.ru' }).click();
    await dialog.getByRole('button', { name: 'Удалить', exact: true }).click();
    await group.getByText('godish.ru', { exact: true }).waitFor({ state: 'detached' });
    await group.getByRole('button', { name: 'Удалить группу' }).click();
    await dialog.getByRole('button', { name: 'Удалить', exact: true }).click();
    await groups.getByText('Групп пока нет.').waitFor();

    await page.getByRole('link', { name: 'К глобусу' }).click();
    await page.locator('#graph').waitFor();
    assert.deepEqual(errors, []);
    console.log('PASS: proxy rules, group creation and removal, batch addresses, remote assignments, priorities and mobile layout.');
  } finally {
    await browser.close();
  }
}

checkProxyPanel(process.argv[2]).catch(error => {
  console.error(error);
  process.exitCode = 1;
});

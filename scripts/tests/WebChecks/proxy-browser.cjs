const { chromium } = require('playwright');
const assert = require('node:assert/strict');

async function checkProxyPanel(url) {
  const browser = await chromium.launch({ channel: process.env.PNT_BROWSER_CHANNEL || 'chrome' });
  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      httpCredentials: { username: 'admin', password: 'web-test-password' },
      viewport: { width: 1280, height: 900 }
    });
    await context.route('**/*', route => new URL(route.request().url()).origin === new URL(url).origin
      ? route.continue() : route.abort());
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(url + '/proxy');
    const appState=await (await page.request.get(url+'/api/state')).json();
    const selectTarget=async id=>{
      await page.locator('#target-toggle').click();
      await page.locator('#target-menu [data-id="'+id+'"]').click();
    };
    await page.getByRole('heading',{name:'Группы прокси',exact:true}).waitFor();
    assert.equal(await page.getByRole('switch',{name:'Проксирование'}).count(),0);
    await selectTarget(appState.self);
    await page.waitForURL(url+'/node/'+appState.self+'/proxy/groups');
    await page.getByRole('link',{name:'Правила',exact:true}).click();
    await page.getByText('Правила ещё не добавлены.', { exact: true }).waitFor();
    const dialog = page.getByRole('dialog');
    const heading = name => dialog.getByRole('heading', { name, exact: true });
    const submit = name => dialog.getByRole('button', { name, exact: true }).click();
    const closed = () => dialog.waitFor({ state: 'hidden' });
    const toggle = page.getByRole('switch', { name: 'Проксирование' });
    // Lose the response only after the real test server has accepted the write.
    const loseConfirmation = async (action, mode='disconnect') => {
      await page.evaluate(mode => {
        const original=window.fetch;
        window.proxyProbe={writes:0,reads:0};
        window.fetch=async (url,options)=>{
          if(!String(url).startsWith('/api/proxy'))return original(url,options);
          if(options?.method==='GET'){
            window.proxyProbe.reads++;
            return original(url,options);
          }
          window.proxyProbe.writes++;
          if(mode==='undelivered')throw new TypeError('Failed to fetch');
          const response=await original(url,options);
          if(!response.ok)return response;
          await response.text();
          if(mode==='timeout')return Response.json({outcomeUnknown:true},{status:503});
          throw new TypeError('Failed to fetch');
        };
        window.restoreFetch=()=>{window.fetch=original;};
      },mode);
      try{
        await action();
        if(mode==='undelivered'){
          await page.locator('#toast-message').filter({hasText:/Не удалось подтвердить изменение/}).waitFor();
        }
        await page.waitForFunction(()=>window.proxyProbe.writes && window.proxyProbe.reads>=2);
        assert.equal(await page.evaluate(()=>window.proxyProbe.writes),1);
      }finally{await page.evaluate(()=>window.restoreFetch());}
    };
    await loseConfirmation(()=>toggle.click(),'undelivered');
    assert.equal(await toggle.isChecked(),false);
    await loseConfirmation(()=>toggle.click());
    await page.getByText(/Включено · активно 0 из 0/).waitFor();
    await toggle.uncheck();
    await page.getByText('Выключено', { exact: true }).waitFor();

    await page.getByRole('button', { name: 'Добавить правило', exact: true }).click();
    await heading('Новое правило').waitFor();
    const destination = dialog.getByLabel('Домен, IP или подсеть');
    await destination.fill('www.*.example.org');
    await dialog.getByLabel('Узел выхода').selectOption('bbbbbbbbbbbbbbbb');
    await submit('Добавить');
    await dialog.getByRole('alert').waitFor();
    assert.equal(await destination.inputValue(), 'www.*.example.org');
    await destination.fill('*.example.org');
    await submit('Добавить');
    await closed();

    const rows = page.locator('.rule-line');
    const frankfurt = rows.filter({ hasText: 'Frankfurt' });
    const london = rows.filter({ hasText: 'London' });
    const up = row => row.getByRole('button', { name: /^Поднять приоритет/ });
    const down = row => row.getByRole('button', { name: /^Понизить приоритет/ });
    const remove = row => row.getByRole('button', { name: /Удалить выход/ });
    await frankfurt.getByText('Основной выход', { exact: true }).waitFor();
    assert(await up(frankfurt).isDisabled() && await down(frankfurt).isDisabled());

    await page.getByRole('button', { name: 'Добавить выход', exact: true }).click();
    await dialog.getByLabel('Узел выхода').selectOption('cccccccccccccccc');
    await submit('Добавить');
    await closed();
    await london.getByText('Резервный выход', { exact: true }).waitFor();
    await loseConfirmation(()=>up(london).click());
    await london.getByText('Основной выход', { exact: true }).waitFor();
    assert(await up(london).isDisabled() && await down(frankfurt).isDisabled());

    await toggle.check();
    await page.getByText(/Ошибка запуска/).first().waitFor();
    await toggle.uncheck();
    await page.getByText('Выключено', { exact: true }).waitFor();
    await page.screenshot({ path: '.test-data/proxy-desktop.png' });
    await remove(frankfurt).click();
    await heading('Удалить выход?').waitFor();
    await submit('Отмена');
    await closed();
    await remove(frankfurt).waitFor();

    await page.setViewportSize({ width: 390, height: 840 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await down(london).click();
    await frankfurt.getByText('Основной выход', { exact: true }).waitFor();
    await remove(frankfurt).click();
    await heading('Удалить выход?').waitFor();
    await page.waitForFunction(()=>document.querySelector('#dialog button[type=submit]')?.disabled===false);
    await page.screenshot({ path: '.test-data/proxy-mobile-dialog.png' });
    await page.keyboard.press('Escape');
    await closed();
    for(const row of [frankfurt,london]){
      await remove(row).click();
      await submit('Удалить');
      await closed();
    }

    await page.getByRole('link', { name: 'Группы', exact: true }).click();
    await page.getByRole('link', { name: 'Группы кластера', exact: true }).click();
    await page.getByRole('button', { name: 'Создать группу', exact: true }).click();
    await dialog.getByLabel('Имя группы').fill('Рабочие ресурсы');
    await submit('Создать');
    await closed();
    await page.getByRole('button', { name: 'Добавить адреса', exact: true }).click();
    await dialog.locator('textarea').fill('92.12.21.0/24,example.org,*.example.net');
    await submit('Добавить');
    await closed();
    await page.getByText('*.example.net', { exact: true }).waitFor();
    async function assign(exit, targetId) {
      await page.getByRole('button', { name: 'Назначить', exact: true }).click();
      const target = dialog.getByLabel('Узел применения');
      if (targetId) await target.selectOption(targetId);
      const exitSelect = dialog.getByLabel('Узел выхода');
      assert.equal(await exitSelect.locator('option[value="' + await target.inputValue() + '"]').count(), 0);
      await exitSelect.selectOption(exit);
      await submit('Назначить');
      await closed();
    }
    await loseConfirmation(()=>assign('bbbbbbbbbbbbbbbb'),'timeout');
    await assign('cccccccccccccccc','bbbbbbbbbbbbbbbb');
    await assign('dddddddddddddddd','bbbbbbbbbbbbbbbb');
    const nat = rows.filter({ hasText: 'NAT node' });
    await loseConfirmation(()=>up(nat).click());
    await nat.getByText('Основной выход', { exact: true }).waitFor();
    await selectTarget('bbbbbbbbbbbbbbbb');
    await page.getByRole('heading',{name:'Выходы на узле Frankfurt',exact:true}).waitFor();
    assert.equal(await frankfurt.count(),0);
    assert.equal(await page.getByRole('button', { name: 'Добавить адреса', exact: true }).count(),0);
    await page.getByRole('button',{name:'Добавить выход',exact:true}).click();
    assert.equal(await dialog.getByLabel('Узел применения').inputValue(),'Frankfurt');
    await submit('Отмена');
    await closed();
    await page.getByRole('link', { name: 'Группы кластера', exact: true }).click();
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.screenshot({ path: '.test-data/proxy-groups-desktop.png' });
    assert(await page.locator('.group-list').evaluate(list=>{
      const card=list.closest('.card').getBoundingClientRect();
      const last=list.lastElementChild.getBoundingClientRect();
      return Math.abs(card.bottom-last.bottom)<=2;
    }));
    await page.getByRole('button', { name: 'Удалить группу Рабочие ресурсы', exact: true }).click();
    await submit('Удалить');
    await closed();
    await page.getByText(/Создайте группу/).waitFor();

    await page.locator('#navigation').getByRole('link',{name:'Пробросы портов',exact:true}).click();
    await selectTarget(appState.self);
    await page.waitForURL(url+'/node/'+appState.self+'/forwards');
    await page.getByRole('button',{name:'Создать проброс',exact:true}).click();
    assert.equal(await dialog.locator('[name=inNode]').inputValue(),appState.self);
    assert.equal(await dialog.locator('[name=inNode]').isDisabled(),true);
    await dialog.locator('[name=outNode]').selectOption(appState.self);
    await dialog.locator('[name=inPort]').fill('48887');
    await dialog.locator('[name=destination]').fill('127.0.0.1');
    await dialog.locator('[name=destinationPort]').fill('8080');
    await submit('Создать');
    await closed();
    await page.getByText(/48887/).first().waitFor();
    await page.getByRole('button',{name:/Удалить проброс/}).first().click();
    await submit('Удалить');
    await closed();
    await page.getByText(/48887/).first().waitFor({state:'hidden'});
    assert.deepEqual(errors, []);
    console.log('PASS: Tabler target switching, proxy rules, validation, fallback priorities, cluster and node groups, modal actions, mobile and scoped TCP forwarding.');
  } finally {
    await browser.close();
  }
}

const url = process.argv[2];
if (!url) throw Error('Usage: node scripts/tests/WebChecks/proxy-browser.cjs <WebChecks --serve URL>');
checkProxyPanel(url).catch(error => { console.error(error); process.exitCode = 1; });

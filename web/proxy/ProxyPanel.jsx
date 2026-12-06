import { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { PriorityButtons, ProxyGroupDialog, ProxyGroupPanel } from './ProxyGroupPanel.jsx';

const groupsApi = '/api/proxy/groups';
function groupUrl(path, group, params = {}) {
  return groupsApi + path + '?' + new URLSearchParams({ group, ...params });
}

async function request(path, options) {
  const response = await fetch(path, options);
  const data = await response.json().catch(() => null);
  if (!response.ok || !data) {
    throw new Error(data?.error ?? (response.status === 403
      ? 'Обновите страницу, чтобы продолжить работу с панелью.'
      : 'Не удалось получить ответ от PNT.'));
  }
  return data;
}

function RuleDialog({ dialog, exits, busy, error, onClose, onSave }) {
  const element = useRef(null);
  const focus = useRef(null);
  const [destination, setDestination] = useState('');
  const [exit, setExit] = useState('');
  const removing = dialog.mode === 'remove';

  useEffect(() => {
    const modal = element.current;
    modal.showModal();
    focus.current?.focus();
    return () => modal.close();
  }, []);

  function submit(event) {
    event.preventDefault();
    if (removing) {
      const { destination, exit, group } = dialog.rule;
      onSave({ destination, exit, ...(group && { group }) });
    } else {
      onSave({ destination: destination.trim(), exit });
    }
  }

  return (
    <dialog ref={element} aria-labelledby="rule-title" onCancel={event => {
      event.preventDefault();
      if (!busy) onClose();
    }}>
      <form onSubmit={submit} aria-busy={busy}>
        <h2 id="rule-title">{removing ? 'Удалить правило?' : 'Новое правило'}</h2>
        {removing ? (
          <p className="dialog-copy">Для <strong className="destination">{dialog.rule.destination}</strong> будет удалён выход через {exits.find(node => node.id === dialog.rule.exit)?.name ?? dialog.rule.exit}.</p>
        ) : (
          <div className="form-fields">
            <label htmlFor="destination">Назначение</label>
            <input id="destination" ref={focus} required value={destination}
              onChange={event => setDestination(event.target.value)} disabled={busy}
              autoComplete="off" autoCapitalize="none" spellCheck={false}
              placeholder="*.example.org" aria-describedby="destination-hint" />
            <p id="destination-hint" className="hint">Домены, маски поддоменов, IP-адреса или подсети CIDR. Разделяйте адреса запятыми.</p>
            <label htmlFor="exit">Узел выхода</label>
            <select id="exit" required value={exit} onChange={event => setExit(event.target.value)} disabled={busy}>
              <option value="">Выберите узел</option>
              {exits.map(node => <option key={node.id} value={node.id}>{node.name} · {node.ip || node.id}</option>)}
            </select>
          </div>
        )}
        {error && <p className="error" role="alert">{error}</p>}
        <div className="dialog-actions">
          <button type="button" className="secondary" ref={removing ? focus : null} onClick={onClose} disabled={busy}>Отмена</button>
          <button className={removing ? 'danger' : 'primary'} disabled={busy || (!removing && (!destination.trim() || !exit))}>
            {busy ? (removing ? 'Удаляем…' : 'Сохраняем…') : removing ? 'Удалить' : 'Добавить'}
          </button>
        </div>
      </form>
    </dialog>
  );
}

function ProxyPanel() {
  const [data, setData] = useState(null);
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');
  const [dialog, setDialog] = useState(null);
  const [dialogError, setDialogError] = useState('');
  const [pending, setPending] = useState(false);
  const mutation = useRef(false);
  const reading = useRef(null);
  const addButton = useRef(null);

  async function refresh() {
    if (mutation.current || reading.current) return;
    const controller = new AbortController();
    reading.current = controller;
    try {
      const snapshot = await request('/api/proxy', { signal: controller.signal });
      if (!controller.signal.aborted) {
        setData(snapshot);
        setLoadError('');
      }
    } catch (error) {
      if (!controller.signal.aborted) setLoadError(error.message);
    } finally {
      if (reading.current === controller) reading.current = null;
    }
  }

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => {
      if (!document.hidden) void refresh();
    }, 8000);
    return () => {
      window.clearInterval(timer);
      reading.current?.abort();
    };
  }, []);

  async function change(path, method, body, onSuccess) {
    if (mutation.current) return;
    mutation.current = true;
    reading.current?.abort();
    reading.current = null;
    setPending(true);
    setActionError('');
    setDialogError('');
    try {
      const result = await request(path, {
        method,
        headers: { 'X-PNT-CSRF': data.csrfToken, ...(body && { 'Content-Type': 'application/json' }) },
        body: body ? JSON.stringify(body) : undefined,
      });
      setData(previous => result.status ? result : { ...previous, status: result });
      setLoadError('');
      onSuccess?.();
    } catch (error) {
      (dialog ? setDialogError : setActionError)(error.message);
    } finally {
      mutation.current = false;
      setPending(false);
    }
  }

  function openDialog(next) {
    setDialogError('');
    setDialog(next);
  }

  function saveRule(rule) {
    if (dialog.mode === 'remove') {
      const path = rule.group ? groupUrl('/nodes', rule.group, { exit: rule.exit }) : '/api/proxy/rules?' + new URLSearchParams(rule);
      void change(path, 'DELETE', null, () => {
        setDialog(null);
        requestAnimationFrame(() => addButton.current?.focus());
      });
    } else {
      void change('/api/proxy/rules', 'POST', rule, () => setDialog(null));
    }
  }

  function saveGroup(values) {
    const group = dialog.group?.name;
    const close = () => setDialog(null);
    switch (dialog.groupAction) {
      case 'create': return change(groupsApi, 'POST', { name: values.name.trim() }, close);
      case 'addAddresses': return change(groupUrl('/addresses', group), 'POST', { address: values.address }, close);
      case 'assign': return change(groupUrl('/nodes', group), 'POST', { target: values.target || undefined, exit: values.exit }, close);
      case 'removeAddress': return change(groupUrl('/addresses', group, { address: dialog.address }), 'DELETE', null, close);
      case 'unassign': return change(groupUrl('/nodes', group, { target: dialog.target, exit: dialog.exit }), 'DELETE', null, close);
      case 'removeGroup': return change(groupUrl('', group), 'DELETE', null, close);
    }
  }

  function groupPriority(group, target, exit, direction) {
    void change(groupUrl('/nodes/priority/' + direction, group), 'POST', { target, exit });
  }

  if (!data) return loadError
    ? <div className="card load-error"><p role="alert">{loadError}</p><button className="secondary" onClick={refresh}>Повторить</button></div>
    : <p className="muted" role="status">Загрузка настроек…</p>;

  const { status, exits, node, groups, nodes } = data;
  const exitCounts = new Map();
  for (const { destination } of status.rules) {
    exitCounts.set(destination, (exitCounts.get(destination) ?? 0) + 1);
  }
  const stateLabel = status.enabled ? (status.error ? 'Ошибка запуска' : 'Включено') : 'Выключено';
  return (
    <>
      {node && <p className="node-line">Текущий узел <strong>{node.name}</strong></p>}
      <section className="card status-card" aria-labelledby="status-title">
        <div className="status-line">
          <div>
            <h2 id="status-title">Проксирование</h2>
            <p className="status-detail" role="status">
              <span className={'dot ' + (status.error ? 'warning' : status.enabled ? 'on' : '')} aria-hidden="true" />
              {pending && !dialog ? 'Применяем настройки…' : stateLabel}
              {status.enabled && <span className="active-count">· Активно {status.active} из {status.destinations ?? exitCounts.size}</span>}
            </p>
          </div>
          <button type="button" className="switch" role="switch" aria-label="Проксирование"
            aria-checked={status.enabled} disabled={pending}
            onClick={() => change('/api/proxy/enabled', 'PUT', { enabled: !status.enabled })}>
            <span className="switch-thumb" />
          </button>
        </div>
        {status.error && <p className="error" role="alert">{status.error}</p>}
        {actionError && <p className="error" role="alert">{actionError}</p>}
      </section>
      {loadError && <div className="connection-error"><p role="alert">Не удалось обновить статус. Показаны последние данные.</p>
        <button className="secondary" onClick={refresh}>Повторить</button></div>}
      <ProxyGroupPanel groups={groups} nodes={nodes} busy={pending} onAction={openDialog}
        onPriority={(group, target, exit, direction) => groupPriority(group.name, target, exit, direction)} />
      <section className="card rules-card" aria-labelledby="rules-title">
        <div className="rules-header">
          <h2 id="rules-title">Правила <span className="count">{status.rules.length}</span></h2>
          <button ref={addButton} className="primary" disabled={pending || !exits.length} onClick={() => openDialog({ mode: 'add' })}>
            <span aria-hidden="true">+</span> Добавить правило
          </button>
        </div>
        {status.rules.length ? (
          <ul className="rules">
            {status.rules.map(rule => {
              const exit = exits.find(node => node.id === rule.exit);
              const exitName = exit?.name ?? rule.exit;
              return (
                <li key={`${rule.destination}/${rule.exit}`}>
                  <div className="rule-details">
                    <strong className="destination">{rule.destination}</strong>
                    <p className="muted" title={rule.exit}>Через {exitName} · Приоритет {rule.priority}</p>
                  </div>
                  <div className="rule-actions">
                    <PriorityButtons subject={'выхода для ' + rule.destination + ' через ' + exitName}
                      index={rule.priority - 1} count={exitCounts.get(rule.destination)} busy={pending}
                      onMove={direction => rule.group
                        ? groupPriority(rule.group, undefined, rule.exit, direction)
                        : change('/api/proxy/rules/priority/' + direction, 'POST', { destination: rule.destination, exit: rule.exit })} />
                    <button type="button" className="remove" disabled={pending} aria-label={`Удалить выход для ${rule.destination} через ${exitName}`}
                      onClick={() => openDialog({ mode: 'remove', rule })}>Удалить</button>
                  </div>
                </li>
              );
            })}
          </ul>
        ) : <p className="empty">Правил пока нет.</p>}
        {!exits.length && <p className="exit-hint">Добавление станет доступно, когда в кластере появится другой узел.</p>}
      </section>
      {dialog && (dialog.groupAction
        ? <ProxyGroupDialog dialog={dialog} nodes={nodes} currentNode={node?.id} busy={pending} error={dialogError}
          onClose={() => setDialog(null)} onSave={saveGroup} />
        : <RuleDialog dialog={dialog} exits={exits} busy={pending} error={dialogError}
          onClose={() => setDialog(null)} onSave={saveRule} />)}
    </>
  );
}

createRoot(document.getElementById('proxy-root')).render(<ProxyPanel />);

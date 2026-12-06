import { useEffect, useId, useRef, useState } from 'react';

export function PriorityButtons({ subject, index, count, busy, onMove }) {
  return [
    { direction: 'up', arrow: '↑', label: 'Поднять приоритет', atEdge: index === 0 },
    { direction: 'down', arrow: '↓', label: 'Опустить приоритет', atEdge: index === count - 1 },
  ].map(({ direction, arrow, label, atEdge }) => (
    <button key={direction} type="button" className="secondary priority-button" disabled={busy || atEdge}
      title={label} aria-label={label + ' ' + subject} onClick={() => onMove(direction)}>
      <span aria-hidden="true">{arrow}</span>
    </button>
  ));
}

export function ProxyGroupPanel({ groups, nodes, busy, onAction, onPriority }) {
  const names = new Map(nodes.map(node => [node.id, node.name]));
  return (
    <section className="card groups-card" aria-labelledby="groups-title">
      <div className="rules-header">
        <h2 id="groups-title">Группы прокси</h2>
        <button type="button" className="primary" disabled={busy} onClick={() => onAction({ groupAction: 'create' })}>
          Создать группу
        </button>
      </div>
      {groups.length === 0 && <p className="empty">Групп пока нет.</p>}
      {groups.map(group => (
        <details className="proxy-group" key={group.id}>
          <summary>
            <strong>{group.name}</strong>
            <span className="muted group-counts">Адреса {group.addresses.length} · Узлы {group.targets.length}</span>
          </summary>
          <div className="group-content">
            <div className="group-heading">
              <h3>Адреса</h3>
              <button type="button" className="secondary" disabled={busy}
                onClick={() => onAction({ groupAction: 'addAddresses', group })}>Добавить адреса</button>
            </div>
            {group.addresses.length ? (
              <ul className="group-items">
                {group.addresses.map(address => (
                  <li key={address}>
                    <span className="destination">{address}</span>
                    <button type="button" className="remove" disabled={busy} aria-label={'Удалить адрес ' + address}
                      onClick={() => onAction({ groupAction: 'removeAddress', group, address })}>Удалить</button>
                  </li>
                ))}
              </ul>
            ) : <p className="muted">В группе пока нет адресов.</p>}
            <div className="group-heading">
              <h3>Назначения</h3>
              <button type="button" className="secondary" disabled={busy || nodes.length < 2}
                onClick={() => onAction({ groupAction: 'assign', group })}>Назначить на узел</button>
            </div>
            {group.targets.length ? (
              group.targets.map(({ node, exits }) => (
                <section className="group-target" key={node}>
                  <h4 title={node}>{names.get(node) ?? node}</h4>
                  <ul className="group-items">
                    {exits.map((exit, index) => {
                      const exitName = names.get(exit) ?? exit;
                      return (
                        <li key={exit}>
                          <div className="rule-details">
                            <span title={exit}>Через {exitName}</span>
                            <p className="muted">Приоритет {index + 1}</p>
                          </div>
                          <div className="rule-actions">
                            <PriorityButtons subject={exitName + ' для узла ' + (names.get(node) ?? node)}
                              index={index} count={exits.length} busy={busy}
                              onMove={direction => onPriority(group, node, exit, direction)} />
                            <button type="button" className="remove" disabled={busy}
                              aria-label={'Снять назначение через ' + exitName + ' для узла ' + (names.get(node) ?? node)}
                              onClick={() => onAction({ groupAction: 'unassign', group, target: node, exit })}>Снять</button>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                </section>
              ))
            ) : <p className="muted">Группа пока не назначена ни на один узел.</p>}
            <div className="group-footer">
              <button type="button" className="remove" disabled={busy}
                onClick={() => onAction({ groupAction: 'removeGroup', group })}>Удалить группу</button>
            </div>
          </div>
        </details>
      ))}
    </section>
  );
}

const forms = {
  create: { title: 'Создать группу', submit: 'Создать' },
  addAddresses: { title: 'Добавить адреса', submit: 'Добавить' },
  assign: { title: 'Назначить группу на узел', submit: 'Назначить' },
  removeGroup: { title: 'Удалить группу?', submit: 'Удалить', destructive: true },
  removeAddress: { title: 'Удалить адрес?', submit: 'Удалить', destructive: true },
  unassign: { title: 'Снять назначение?', submit: 'Снять', destructive: true },
};

export function ProxyGroupDialog({ dialog, nodes, currentNode, busy, error, onClose, onSave }) {
  const element = useRef(null);
  const titleId = useId();
  const [selectedTarget, setSelectedTarget] = useState('');
  const target = selectedTarget || currentNode;
  const { groupAction: action, group } = dialog;
  const { title, submit, destructive } = forms[action];
  const existingExits = group?.targets.find(assignment => assignment.node === target)?.exits ?? [];
  const exits = nodes.filter(node => node.id !== target && !existingExits.includes(node.id));
  const nameOf = id => nodes.find(node => node.id === id)?.name ?? id;

  useEffect(() => {
    const modal = element.current;
    modal.showModal();
    return () => modal.close();
  }, []);

  return (
    <dialog ref={element} aria-labelledby={titleId} onCancel={event => {
      event.preventDefault();
      if (!busy) onClose();
    }}>
      <form aria-busy={busy} onSubmit={event => {
        event.preventDefault();
        onSave(Object.fromEntries(new FormData(event.currentTarget)));
      }}>
        <h2 id={titleId}>{title}</h2>
        {(action === 'addAddresses' || action === 'assign') && <p className="dialog-copy">{group.name}</p>}
        {action === 'create' && (
          <div className="form-fields">
            <label htmlFor="group-name">Имя группы</label>
            <input id="group-name" name="name" required maxLength={64} disabled={busy} autoComplete="off" />
          </div>
        )}
        {action === 'addAddresses' && (
          <div className="form-fields">
            <label htmlFor="group-addresses">Адреса группы</label>
            <textarea id="group-addresses" name="address" rows={3} required disabled={busy} spellCheck={false}
              placeholder="92.12.21.0/24,godish.ru,*.adm.ru" aria-describedby="group-address-hint" />
            <p id="group-address-hint" className="hint">Разделяйте домены, маски, IP-адреса и подсети запятыми.</p>
          </div>
        )}
        {action === 'assign' && (
          <div className="form-fields">
            <label htmlFor="group-target">Узел применения</label>
            <select id="group-target" name="target" required={!currentNode} value={selectedTarget}
              onChange={event => setSelectedTarget(event.target.value)} disabled={busy}>
              <option value="">{currentNode ? 'Текущий узел · ' + nameOf(currentNode) : 'Выберите узел'}</option>
              {nodes.filter(node => node.id !== currentNode)
                .map(node => <option key={node.id} value={node.id}>{node.name} · {node.ip || node.id}</option>)}
            </select>
            <label htmlFor="group-exit">Узел выхода</label>
            <select id="group-exit" key={target} name="exit" required disabled={busy || !target || exits.length === 0}>
              <option value="">{target && exits.length === 0 ? 'Нет других выходов' : 'Выберите выход'}</option>
              {exits.map(node => <option key={node.id} value={node.id}>{node.name} · {node.ip || node.id}</option>)}
            </select>
          </div>
        )}
        {action === 'removeGroup' && <p className="dialog-copy">Группа <strong>{group.name}</strong> будет удалена со всех узлов.</p>}
        {action === 'removeAddress' && <p className="dialog-copy">Адрес <strong className="destination">{dialog.address}</strong> будет удалён из группы <strong>{group.name}</strong> на всех узлах.</p>}
        {action === 'unassign' && <p className="dialog-copy">Для узла <strong>{nameOf(dialog.target)}</strong> будет снят выход через <strong>{nameOf(dialog.exit)}</strong> в группе <strong>{group.name}</strong>.</p>}
        {error && <p role="alert" className="error">{error}</p>}
        <div className="dialog-actions">
          <button type="button" className="secondary" onClick={onClose} disabled={busy}>Отмена</button>
          <button className={destructive ? 'danger' : 'primary'} disabled={busy || (action === 'assign' && (!target || exits.length === 0))}>
            {busy ? 'Сохраняем…' : submit}
          </button>
        </div>
      </form>
    </dialog>
  );
}

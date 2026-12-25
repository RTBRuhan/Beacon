'use strict';
// Modal sheets, confirmations, context menu, toasts and the busy cover.
(() => {
  const { h, icon } = window.Beacon;
  const layer = () => document.getElementById('overlays');

  const toast = (message) => {
    const item = h('div', { class: 'toast' }, message);
    document.getElementById('toasts').append(item);
    setTimeout(() => item.remove(), 4500);
  };

  // A centred sheet built on <dialog>, which handles focus and Escape for us.
  const sheet = (title, content, actions = []) => {
    const dialog = h('dialog', { class: 'sheet', 'aria-label': title });
    const close = () => dialog.remove();
    dialog.append(
      h('header', {}, h('h2', {}, title),
        h('button', { class: 'icon-button', 'aria-label': 'Close', onClick: close }, icon('close'))),
      h('div', { class: 'sheet-body' }, content),
      h('footer', {}, actions),
    );
    dialog.addEventListener('cancel', close);
    layer().append(dialog);
    dialog.showModal();
    return { dialog, close };
  };

  // Buttons are { label, value, kind }. Resolves with the pressed value, or null for Cancel.
  const choose = (title, message, choices) =>
    new Promise((resolve) => {
      const answer = (value) => {
        resolve(value);
        box.close();
      };
      const box = sheet(title, h('p', {}, message), [
        h('button', { onClick: () => answer(null), autofocus: true }, 'Cancel'),
        choices.map((c) => h('button', { class: c.kind || '', onClick: () => answer(c.value) }, c.label)),
      ].flat());
      box.dialog.querySelector('header button').addEventListener('click', () => resolve(null));
      box.dialog.addEventListener('cancel', () => resolve(null));
    });

  // Resolves true only when the named action button is pressed.
  const confirm = async (title, message, actionLabel, { danger = false } = {}) =>
    Boolean(await choose(title, message, [{ label: actionLabel, value: true, kind: danger ? 'danger' : 'primary' }]));

  const alert = (title, message) => {
    const box = sheet(title, h('p', {}, message), [
      h('button', { class: 'primary', onClick: () => box.close(), autofocus: true }, 'OK'),
    ]);
  };

  const prompt = (title, value, actionLabel) =>
    new Promise((resolve) => {
      const input = h('input', { type: 'text', value, 'aria-label': title, spellcheck: false });
      const answer = (result) => {
        resolve(result);
        box.close();
      };
      input.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') answer(input.value.trim());
      });
      const box = sheet(title, input, [
        h('button', { onClick: () => answer(null) }, 'Cancel'),
        h('button', { class: 'primary', onClick: () => answer(input.value.trim()) }, actionLabel),
      ]);
      box.dialog.querySelector('header button').addEventListener('click', () => resolve(null));
      box.dialog.addEventListener('cancel', () => resolve(null));
      input.focus();
      const dot = value.lastIndexOf('.');
      input.setSelectionRange(0, dot > 0 ? dot : value.length);
    });

  const busy = (message) => {
    const cover = h('dialog', { class: 'busy', 'aria-label': message },
      h('div', { class: 'spinner' }), h('p', {}, message));
    cover.addEventListener('cancel', (event) => event.preventDefault());
    layer().append(cover);
    cover.showModal();
    return () => cover.remove();
  };

  let openMenu = null;
  const closeMenu = () => {
    openMenu?.remove();
    openMenu = null;
  };

  // items: [{ label, run, disabled, danger }] or 'separator'.
  const menu = (x, y, items) => {
    closeMenu();
    const buttons = items.map((item) =>
      item === 'separator'
        ? h('hr')
        : h('button', {
            role: 'menuitem',
            class: item.danger ? 'danger-text' : '',
            disabled: item.disabled,
            onClick: () => {
              closeMenu();
              item.run();
            },
          }, item.label));
    openMenu = h('div', { class: 'menu', role: 'menu' }, buttons);
    document.body.append(openMenu);
    const { width, height } = openMenu.getBoundingClientRect();
    openMenu.style.left = `${Math.min(x, window.innerWidth - width - 8)}px`;
    openMenu.style.top = `${Math.min(y, window.innerHeight - height - 8)}px`;
    openMenu.querySelector('button:not(:disabled)')?.focus();
    openMenu.addEventListener('keydown', (event) => {
      const enabled = [...openMenu.querySelectorAll('button:not(:disabled)')];
      const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
      if (step) {
        const next = (enabled.indexOf(document.activeElement) + step + enabled.length) % enabled.length;
        enabled[next].focus();
        event.preventDefault();
      }
      if (event.key === 'Escape') closeMenu();
      event.stopPropagation();
    });
  };

  document.addEventListener('pointerdown', (event) => {
    if (openMenu && !openMenu.contains(event.target)) closeMenu();
  });
  window.addEventListener('blur', closeMenu);
  // The browser's own right-click menu has nothing useful here, except in text boxes.
  document.addEventListener('contextmenu', (event) => {
    if (!event.target.closest('input')) event.preventDefault();
  });

  Object.assign(window.Beacon, { toast, sheet, choose, confirm, alert, prompt, busy, menu });
})();

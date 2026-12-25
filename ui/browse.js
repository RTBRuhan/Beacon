'use strict';
// The file browser: listing, selection, keyboard, menus and file actions.
(() => {
  const B = window.Beacon;
  const { h, icon, formatSize, formatDate } = B;
  const state = B.state = {
    view: { kind: 'home' },
    back: [],
    forward: [],
    folder: null,
    error: null,
    loading: false,
    selection: new Set(),
    anchor: null,
    clipboard: null,
    filter: '',
    sort: { key: 'name', direction: 1 },
    places: [],
    drives: [],
    computer: '',
    settings: { showHidden: false, gridView: false, addedComputers: [] },
  };

  const parentOf = (path) => path.replace(/\\[^\\]+\\?$/, '');
  const joinedName = (path) => path.split('\\').filter(Boolean).pop() || path;

  const visibleItems = () => {
    const needle = state.filter.toLowerCase();
    const { key, direction } = state.sort;
    const compare = {
      name: (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }),
      modified: (a, b) => (a.modified || 0) - (b.modified || 0),
      size: (a, b) => a.size - b.size,
    }[key];
    return (state.folder?.items || [])
      .filter((item) => (state.settings.showHidden || !item.hidden) && item.name.toLowerCase().includes(needle))
      .sort((a, b) => (b.isDir - a.isDir) || compare(a, b) * direction);
  };

  // Only what can be seen counts as selected, so nothing hidden is ever acted on.
  const selectedItems = () => visibleItems().filter((item) => state.selection.has(item.path));

  const pruneSelection = () => {
    state.selection = new Set(selectedItems().map((item) => item.path));
    if (!state.selection.has(state.anchor)) state.anchor = null;
  };

  const select = (path, event = {}) => {
    const paths = visibleItems().map((item) => item.path);
    if (event.shiftKey && state.anchor) {
      const [from, to] = [paths.indexOf(state.anchor), paths.indexOf(path)].sort((a, b) => a - b);
      state.selection = new Set(paths.slice(from, to + 1));
    } else if (event.ctrlKey) {
      if (!state.selection.delete(path)) state.selection.add(path);
      state.anchor = path;
    } else {
      state.selection = new Set([path]);
      state.anchor = path;
    }
    paintSelection();
    B.renderPanel();
  };

  const paintSelection = () => {
    for (const element of document.querySelectorAll('[data-path]')) {
      const selected = state.selection.has(element.dataset.path);
      element.classList.toggle('selected', selected);
      element.setAttribute('aria-selected', selected);
    }
  };

  // File actions report their own errors, then show what is on disk now.
  const attempt = async (work) => {
    try {
      await work();
    } catch (error) {
      B.alert('That did not work', error.message);
    }
    await B.refresh();
  };

  const open = async (item, confirmed = false) => {
    if (item.isDir) {
      B.go({ kind: 'folder', path: item.path });
      return;
    }
    try {
      await window.api.open(item.path, confirmed);
    } catch (error) {
      if (error.code !== 'confirm') B.alert('Cannot open', error.message);
      else if (await B.confirm('Open a program from the network?', error.message, 'Open anyway', { danger: true })) {
        await open(item, true);
      }
    }
  };

  // Moving or deleting a shared folder breaks its share, and a new folder of the same name
  // would be shared at once. Resolves false when the person backs out.
  const releaseShares = async (paths) => {
    let affected;
    try {
      affected = await window.api.affected(paths);
    } catch (error) {
      return B.confirm('Cannot check for shared folders',
        `${error.message}\nIf something here is shared, its share will stop working.`, 'Continue anyway', { danger: true });
    }
    if (!affected.length) return true;
    const names = affected.map((share) => share.name);
    const answer = await B.choose('This is shared',
      `Shared as “${names.join('”, “')}”. After this, the share points at a missing folder, and a new folder with the same name would be shared straight away.`,
      [{ label: 'Keep sharing and continue', value: 'keep' },
        { label: 'Stop sharing and continue', value: 'stop', kind: 'primary' }]);
    if (answer === 'stop') return B.perform({ type: 'unshare', names }, 'Sharing stopped');
    return answer === 'keep';
  };

  const remove = async (items) => {
    if (!items.length) return;
    const paths = items.map((item) => item.path);
    const what = items.length === 1 ? `“${items[0].name}”` : `${items.length} items`;
    if (!await releaseShares(paths)) return;
    await attempt(async () => {
      try {
        await window.api.remove(paths, false);
        B.toast(`${what} moved to the Recycle Bin`);
      } catch (error) {
        if (error.code !== 'confirm') throw error;
        if (await B.confirm(`Permanently delete ${what}?`, error.message, 'Delete permanently', { danger: true })) {
          await window.api.remove(paths, true);
        }
      }
    });
  };

  const rename = async (item) => {
    const name = await B.prompt('Rename', item.name, 'Rename');
    if (!name || name === item.name) return;
    if (item.isDir && !await releaseShares([item.path])) return;
    await attempt(() => window.api.rename(item.path, name));
  };

  // Nothing is created until the name is confirmed.
  const newFolder = async () => {
    const parent = state.view.path;
    const name = await B.prompt('New folder', 'New folder', 'Create');
    if (name) await attempt(() => window.api.newFolder(parent, name));
  };

  const keep = (cut) => {
    const paths = selectedItems().map((item) => item.path);
    if (!paths.length) return;
    state.clipboard = { paths, cut };
    B.toast(`${paths.length === 1 ? '1 item' : `${paths.length} items`} ready to paste`);
  };

  const pasteProblems = (report) => [
    ...report.failed.map((failure) => `${joinedName(failure.path)}: ${failure.message}`),
    ...report.skipped.map((path) => `${path}: links to other folders are not copied`),
  ];

  const paste = async (into = state.view.path) => {
    const held = state.clipboard;
    if (!held) return;
    if (held.cut && !await releaseShares(held.paths)) return;
    const release = B.busy('Copying…');
    await attempt(async () => {
      let report;
      try {
        report = await window.api.paste(held.paths, into, held.cut);
      } finally {
        release();
      }
      // What did not move stays on the clipboard, so Paste can be tried again.
      if (held.cut) state.clipboard = report.remaining.length ? { paths: report.remaining, cut: true } : null;
      const problems = pasteProblems(report);
      if (problems.length) B.alert(`${report.done} of ${held.paths.length} pasted`, problems.join('\n'));
    });
  };

  const menuFor = (item, x, y) => {
    const many = state.selection.size > 1;
    const folder = item.isDir && !many && !state.folder.network;
    const own = folder ? (item.shares || []).filter((share) => !share.inherited) : [];
    B.menu(x, y, [
      { label: 'Open', run: () => open(item), disabled: many },
      folder && { label: 'Share…', run: () => B.openShareSheet(item.path) },
      ...own.map((share) => ({ label: `Connection info${own.length > 1 ? ` for “${share.name}”` : ''}`, run: () => B.openConnection(share.name) })),
      ...own.map((share) => ({ label: `Stop sharing${own.length > 1 ? ` “${share.name}”` : ''}`, run: () => B.stopSharing(share.name) })),
      'separator',
      { label: 'Copy', run: () => keep(false) },
      { label: 'Cut', run: () => keep(true) },
      item.isDir && !many && { label: 'Paste into folder', run: () => paste(item.path), disabled: !state.clipboard },
      { label: 'Rename', run: () => rename(item), disabled: many },
      { label: state.folder.network ? 'Delete permanently…' : 'Delete', run: () => remove(selectedItems()), danger: true },
    ].filter(Boolean));
  };

  const backgroundMenu = (x, y) => B.menu(x, y, [
    { label: 'New folder', run: newFolder },
    { label: 'Paste', run: () => paste(), disabled: !state.clipboard },
    !state.folder.network && { label: 'Share this folder…', run: () => B.openShareSheet(state.view.path) },
    { label: 'Refresh', run: () => B.refresh() },
  ].filter(Boolean));

  const LEVELS = ['No access', 'View only', 'Can edit', 'Full control'];

  // One badge per folder shared itself, showing the strongest access any of its shares gives.
  const badge = (shares) => {
    const own = (shares || []).filter((share) => !share.inherited);
    if (!own.length) return null;
    const level = own.map((s) => s.level).sort((a, b) => LEVELS.indexOf(b) - LEVELS.indexOf(a))[0];
    return h('span', { class: 'badge', title: `Shared as ${own.map((s) => s.name).join(', ')}` }, icon('people'), level);
  };

  const itemProps = (item, index) => ({
    'data-path': item.path,
    role: 'option',
    tabindex: index === 0 ? 0 : -1,
    'aria-selected': state.selection.has(item.path),
    class: `item ${state.selection.has(item.path) ? 'selected' : ''} ${item.hidden ? 'dim' : ''}`,
    onClick: (event) => select(item.path, event),
    onDblclick: () => open(item),
    onContextmenu: (event) => {
      event.preventDefault();
      event.stopPropagation();
      if (!state.selection.has(item.path)) select(item.path);
      menuFor(item, event.clientX, event.clientY);
    },
    onKeydown: (event) => itemKey(event, item),
  });

  const itemKey = (event, item) => {
    const elements = [...document.querySelectorAll('[data-path]')];
    const index = elements.indexOf(event.currentTarget);
    const columns = state.settings.gridView
      ? elements.filter((e) => e.offsetTop === elements[0].offsetTop).length : 1;
    const step = { ArrowDown: columns, ArrowUp: -columns, ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (step) {
      const next = elements[index + step];
      if (next) {
        next.focus();
        select(next.dataset.path, event);
      }
    } else if (event.key === 'Enter') {
      open(item);
    } else if (event.key === ' ') {
      select(item.path, event);
    } else if (event.key === 'F2') {
      rename(item);
    } else if (event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) {
      const box = event.currentTarget.getBoundingClientRect();
      if (!state.selection.has(item.path)) select(item.path);
      menuFor(item, box.left + 40, box.top + 24);
    } else {
      return;
    }
    event.preventDefault();
  };

  // Shortcuts that act on the folder as a whole.
  document.addEventListener('keydown', (event) => {
    if (state.view.kind !== 'folder' || event.target.closest('input, select, dialog, .menu')) return;
    const key = event.key.toLowerCase();
    if (event.ctrlKey && key === 'c') keep(false);
    else if (event.ctrlKey && key === 'x') keep(true);
    else if (event.ctrlKey && key === 'v') paste();
    else if (event.ctrlKey && key === 'a') {
      state.selection = new Set(visibleItems().map((item) => item.path));
      paintSelection();
      B.renderPanel();
    } else if (event.key === 'Delete') remove(selectedItems());
    else if (event.key === 'Escape') {
      state.selection.clear();
      paintSelection();
      B.renderPanel();
    } else return;
    event.preventDefault();
  });

  const columnHeader = (key, label) => h('button', {
    class: state.sort.key === key ? 'sorted' : '',
    onClick: () => {
      state.sort = { key, direction: state.sort.key === key ? -state.sort.direction : 1 };
      B.renderContent();
    },
  }, label, state.sort.key === key ? (state.sort.direction > 0 ? ' ↑' : ' ↓') : '');

  const fileIcon = (item) => icon(item.isDir ? 'folder' : 'file', item.isDir ? 'folder-icon' : 'file-icon');

  const listRow = (item, index) => h('div', itemProps(item, index),
    h('span', { class: 'name' }, fileIcon(item), h('span', { class: 'label' }, item.name), badge(item.shares)),
    h('span', { class: 'muted' }, formatDate(item.modified)),
    h('span', { class: 'muted size' }, item.isDir ? '' : formatSize(item.size)));

  const tile = (item, index) => h('div', itemProps(item, index),
    fileIcon(item), h('span', { class: 'label', title: item.name }, item.name), badge(item.shares));

  const renderFolder = () => {
    pruneSelection();
    const items = visibleItems();
    const grid = state.settings.gridView;
    const body = items.length
      ? h('div', { class: grid ? 'tiles' : 'rows', role: 'listbox', 'aria-multiselectable': true, 'aria-label': 'Files' },
          items.map(grid ? tile : listRow))
      : B.emptyState('folder', state.filter ? 'Nothing matches your search' : 'This folder is empty');
    return h('div', {
      class: 'browser',
      onClick: (event) => {
        if (!event.target.closest('[data-path], button')) {
          state.selection.clear();
          paintSelection();
          B.renderPanel();
        }
      },
      onContextmenu: (event) => {
        event.preventDefault();
        backgroundMenu(event.clientX, event.clientY);
      },
    },
    !grid && h('div', { class: 'columns' },
      columnHeader('name', 'Name'), columnHeader('modified', 'Modified'), columnHeader('size', 'Size')),
    body);
  };

  Object.assign(B, { renderFolder, newFolder, parentOf, joinedName, selectedItems, badge });
})();

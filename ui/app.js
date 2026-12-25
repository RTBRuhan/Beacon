'use strict';
// Window layout, navigation and the information panel.
(() => {
  const B = window.Beacon;
  const { h, icon, formatDate, formatSize } = B;
  const state = B.state;
  state.computers = [];
  state.searching = false;
  state.networkError = null;
  let request = 0;

  const parts = {};
  const layout = () => {
    parts.sidebar = h('nav', { class: 'sidebar', 'aria-label': 'Places' });
    parts.toolbar = h('header', { class: 'toolbar' });
    parts.content = h('main', { class: 'content' });
    parts.panel = h('aside', { class: 'info', 'aria-label': 'Details' });
    document.getElementById('app').replaceChildren(parts.sidebar,
      h('div', { class: 'workspace' }, parts.toolbar, h('div', { class: 'body' }, parts.content, parts.panel)));
  };

  const sameView = (a, b) => a.kind === b.kind && a.path === b.path && a.host === b.host;

  const show = async (view) => {
    state.view = view;
    state.folder = null;
    state.error = null;
    state.filter = '';
    state.selection.clear();
    state.loading = view.kind === 'folder';
    renderAll();
    if (view.kind === 'folder') await loadFolder();
    if (view.kind === 'network' && !state.computers.length && !state.searching) findComputers();
  };

  const go = (view) => {
    if (sameView(view, state.view)) return show(view);
    state.back.push(state.view);
    state.forward = [];
    return show(view);
  };

  const travel = (from, to) => {
    if (!from.length) return;
    to.push(state.view);
    show(from.pop());
  };

  const loadFolder = async () => {
    const mine = ++request;
    let folder = null;
    let error = null;
    try {
      folder = await window.api.listFolder(state.view.path);
    } catch (problem) {
      error = problem;
    }
    // A slower, older request must not replace a newer screen.
    if (mine !== request || state.view.kind !== 'folder') return;
    Object.assign(state, { folder, error, loading: false });
    renderContent();
    renderPanel();
  };

  const refresh = async () => {
    if (state.view.kind === 'folder') {
      const kept = new Set(state.selection);
      await loadFolder();
      state.selection = new Set((state.folder?.items || []).map((i) => i.path).filter((p) => kept.has(p)));
    }
    renderContent();
    renderPanel();
  };

  const findComputers = async () => {
    state.searching = true;
    state.networkError = null;
    renderSidebar();
    if (state.view.kind === 'network') renderContent();
    try {
      state.computers = await window.api.computers();
    } catch (error) {
      state.networkError = error.message;
    }
    state.searching = false;
    renderSidebar();
    if (state.view.kind === 'network') renderContent();
  };

  const saveSettings = async (changes) => {
    const settings = { ...state.settings, ...changes };
    try {
      await window.api.saveSettings(settings);
    } catch (error) {
      B.alert('Could not save', error.message);
      return false;
    }
    state.settings = settings;
    renderAll();
    return true;
  };

  const link = (iconName, label, view, extra = '') => h('button', {
    class: `nav ${extra} ${sameView(view, state.view) ? 'current' : ''}`,
    'aria-current': sameView(view, state.view) ? 'page' : false,
    title: label,
    onClick: () => go(view),
  }, icon(iconName), h('span', {}, label));

  const renderSidebar = () => {
    parts.sidebar.replaceChildren(
      h('div', { class: 'brand' }, h('span', { class: 'mark' }), 'Beacon'),
      h('div', { class: 'scroll' },
        link('computer', 'This PC', { kind: 'home' }),
        state.places.map((p) => link(p.kind, p.name, { kind: 'folder', path: p.path }, 'sub')),
        state.drives.map((d) => link(d.kind === 'network' ? 'network' : 'drive', d.name, { kind: 'folder', path: d.path }, 'sub')),
        h('hr'),
        link('people', 'Shared by me', { kind: 'shares' }),
        link('network', 'On the network', { kind: 'network' }),
        state.computers.map((c) => link('computer', c.host, { kind: 'computer', host: c.host }, 'sub'))),
      h('div', { class: 'bottom' },
        link('shield', 'Safety', { kind: 'safety' }),
        link('settings', 'Settings', { kind: 'settings' })));
  };

  const TITLES = { home: 'This PC', shares: 'Shared by me', network: 'On the network', safety: 'Safety', settings: 'Settings' };

  const breadcrumb = () => {
    const { kind, path, host } = state.view;
    if (kind !== 'folder') return h('h1', {}, kind === 'computer' ? host : TITLES[kind]);
    const unc = path.startsWith('\\\\');
    const names = path.split('\\').filter(Boolean);
    const last = names.length - 1;
    // Long paths keep the drive and the nearest folders, so the current one is always visible.
    const crumbs = names.map((name, index) => {
      if (last > 3 && index > 0 && index < last - 1) {
        return index === 1 && [icon('forward', 'separator'), h('span', { class: 'muted' }, '…')];
      }
      let target = names.slice(0, index + 1).join('\\');
      if (unc) target = `\\\\${target}`;
      else if (index === 0) target += '\\';
      const view = unc && index === 0 ? { kind: 'computer', host: name } : { kind: 'folder', path: target };
      return [index > 0 && icon('forward', 'separator'), h('button', { onClick: () => go(view) }, name)];
    });
    return h('div', { class: 'breadcrumb' }, crumbs);
  };

  const iconButton = (name, label, onClick, disabled = false) =>
    h('button', { class: 'icon-button', title: label, 'aria-label': label, onClick, disabled }, icon(name));

  const renderToolbar = () => {
    const inFolder = state.view.kind === 'folder';
    parts.toolbar.replaceChildren(...[
      iconButton('back', 'Back', () => travel(state.back, state.forward), !state.back.length),
      iconButton('forward', 'Forward', () => travel(state.forward, state.back), !state.forward.length),
      breadcrumb(),
      h('span', { class: 'grow' }),
      inFolder && h('label', { class: 'search' }, icon('search'),
        h('input', { type: 'search', placeholder: 'Search this folder', 'aria-label': 'Search this folder', value: state.filter,
          onInput: (event) => {
            state.filter = event.target.value;
            renderContent();
            renderPanel();
          } })),
      inFolder && iconButton(state.settings.gridView ? 'list' : 'grid',
        state.settings.gridView ? 'Show as list' : 'Show as grid',
        () => saveSettings({ gridView: !state.settings.gridView })),
      inFolder && iconButton('refresh', 'Refresh', refresh),
      inFolder && h('button', { onClick: B.newFolder }, icon('folderPlus'), 'New folder'),
    ].filter(Boolean));
  };

  const folderContent = () => {
    if (state.loading) return B.loading('Opening…');
    if (state.error) {
      const titles = { denied: 'You do not have access', missing: 'Folder not found' };
      const host = state.view.path.startsWith('\\\\') && state.view.path.split('\\')[2];
      const signIn = state.error.code === 'denied' && host && h('button', {
        class: 'primary',
        onClick: async () => {
          try {
            await window.api.signIn(host);
            show(state.view);
          } catch (error) {
            B.alert('Could not sign in', error.message);
          }
        },
      }, 'Sign in…');
      return B.emptyState('warning', titles[state.error.code] || 'Cannot open this folder', state.error.message, signIn);
    }
    return B.renderFolder();
  };

  const renderContent = () => {
    const { kind, host } = state.view;
    let screen;
    if (kind === 'folder') screen = folderContent();
    else if (kind === 'computer') screen = B.screens.computer(host);
    else screen = B.screens[kind]();
    parts.content.replaceChildren(screen);
  };

  // `shares` lists every share the folder can be seen through; null means it could not be checked.
  const sharingSection = (path, shares) => {
    const own = (shares || []).filter((share) => !share.inherited);
    const above = (shares || []).filter((share) => share.inherited);
    const toggle = h('input', {
      type: 'checkbox', class: 'switch', role: 'switch', checked: own.length > 0, 'aria-label': 'Share this folder',
      onChange: async (event) => {
        // The switch shows what is true, so it only moves once Windows has made the change.
        event.target.checked = own.length > 0;
        if (own.length > 1) await go({ kind: 'shares' });
        else if (own.length === 1) await B.stopSharing(own[0].name);
        else await B.openShareSheet(path);
      },
    });
    return h('section', { class: 'sharing' },
      h('label', { class: 'setting' }, h('strong', {}, 'Share on this network'), toggle),
      !shares && h('p', { class: 'notice warn' }, 'Beacon could not check whether this folder is shared.'),
      own.map((share) => [
        h('p', {}, B.badge([share]), ' as “', share.name, '”'),
        h('button', { onClick: () => B.openConnection(share.name) }, 'Connection info'),
      ]),
      above.map((share) => h('p', { class: 'notice warn' },
        `Shared as part of “${share.name}” (${share.level}). Anyone who can open that share can see this folder.`)),
      shares?.length === 0 && h('p', { class: 'muted' }, 'Neither this folder nor one above it is shared.'),
      shares?.length > 0 && h('button', { class: 'link', onClick: () => go({ kind: 'shares' }) }, 'Manage'));
  };

  const renderPanel = () => {
    const visible = state.view.kind === 'folder' && state.folder;
    parts.panel.hidden = !visible;
    if (!visible) return;
    const selected = B.selectedItems();
    if (selected.length > 1) {
      parts.panel.replaceChildren(icon('copy', 'large'), h('h2', {}, `${selected.length} items`),
        h('p', { class: 'muted' }, formatSize(selected.reduce((sum, item) => sum + item.size, 0))));
      return;
    }
    const item = selected[0];
    const path = item ? item.path : state.view.path;
    const isDir = item ? item.isDir : true;
    const shares = item ? item.shares : state.folder.shares;
    let sharing = null;
    if (isDir) {
      sharing = state.folder.network
        ? h('p', { class: 'muted' }, 'This folder is on another computer. Share it from there.')
        : sharingSection(path, shares);
    }
    parts.panel.replaceChildren(...[
      icon(isDir ? 'folder' : 'file', `large ${isDir ? 'folder-icon' : 'file-icon'}`),
      h('h2', {}, item ? item.name : B.joinedName(path)),
      h('p', { class: 'muted' }, item ? [isDir ? 'Folder' : formatSize(item.size), ' · ', formatDate(item.modified)]
        : `${state.folder.items.length} items`),
      sharing,
    ].filter(Boolean));
  };

  const renderAll = () => {
    renderSidebar();
    renderToolbar();
    renderContent();
    renderPanel();
  };

  Object.assign(B, { go, refresh, renderContent, renderPanel, findComputers, saveSettings });

  B.ready = (async () => {
    layout();
    try {
      const info = await window.api.start();
      Object.assign(state, {
        places: info.places, drives: info.drives, settings: info.settings, computer: info.computer,
      });
    } catch (error) {
      B.alert('Beacon could not start', error.message);
    }
    renderAll();
  })();
})();

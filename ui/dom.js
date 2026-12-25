'use strict';
// Element and icon helpers. Names of files, shares and computers are only ever set as text.
window.Beacon = window.Beacon || {};
(() => {
  const append = (element, children) => {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      element.append(child instanceof Node ? child : String(child));
    }
    return element;
  };

  // h('button', { class: 'primary', onClick }, 'Share')
  const h = (tag, props = {}, ...children) => {
    const element = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (value === null || value === undefined || value === false) continue;
      if (key.startsWith('on')) element.addEventListener(key.slice(2).toLowerCase(), value);
      else if (key === 'class') element.className = value;
      else if (key in element && key !== 'role' && key !== 'list') element[key] = value;
      else element.setAttribute(key, value === true ? '' : value);
    }
    return append(element, children);
  };

  const PATHS = {
    back: 'M15 5l-7 7 7 7',
    forward: 'M9 5l7 7-7 7',
    search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
    grid: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',
    list: 'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01',
    folder: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
    folderPlus: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM12 10v6M9 13h6',
    file: 'M6 3h8l5 5v11a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM14 3v5h5',
    drive: 'M5 5h14l2 9v4a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-4zM3 14h18M17 16.5h.01',
    computer: 'M4 5h16v11H4zM9 20h6M12 16v4',
    network: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
    desktop: 'M3 5h18v11H3zM8 20h8M12 16v4',
    documents: 'M6 3h8l5 5v13H6zM14 3v5h5M9 13h6M9 17h6',
    downloads: 'M12 4v11M7 11l5 5 5-5M5 20h14',
    pictures: 'M4 5h16v14H4zM4 16l5-5 4 4 3-3 4 4M15 9h.01',
    music: 'M9 18V6l10-2v12M9 18a3 3 0 1 1-6 0 3 3 0 0 1 6 0zM19 16a3 3 0 1 1-6 0 3 3 0 0 1 6 0z',
    videos: 'M3 6h13v12H3zM16 10l5-3v10l-5-3',
    people: 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM2 21c0-4 3-6 7-6s7 2 7 6M16 4a4 4 0 0 1 0 7M18 15c3 .5 4 2.500 4 6',
    shield: 'M12 3l8 3v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6zM9 12l2 2 4-4',
    settings: 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM19 12l2-1-1.500-4-2.200.6-1.400-1.400.6-2.200-4-1.500-1 2h-1l-1-2-4 1.500.6 2.200-1.400 1.400L3 7l-1.500 4 2 1v1l-2 1 1.500 4 2.200-.6 1.400 1.400-.6 2.200 4 1.500 1-2h1l1 2 4-1.500-.6-2.200 1.400-1.400 2.200.6 1.500-4-2-1z',
    copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
    refresh: 'M20 11a8 8 0 1 0-2 6M20 5v6h-6',
    warning: 'M12 4l9 16H3zM12 10v4M12 17h.01',
    check: 'M5 12l5 5L20 7',
    close: 'M6 6l12 12M18 6L6 18',
  };

  const icon = (name, extra = '') => {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('class', `icon icon-${name} ${extra}`);
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', PATHS[name] || PATHS.file);
    svg.append(path);
    return svg;
  };

  const formatSize = (bytes) => {
    if (bytes < 1024) return `${bytes} B`;
    const units = ['KB', 'MB', 'GB', 'TB'];
    let value = bytes / 1024;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
      value /= 1024;
      unit += 1;
    }
    return `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
  };

  const formatDate = (milliseconds) =>
    milliseconds
      ? new Date(milliseconds).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
      : '';

  const copyButton = (text) =>
    h('button', {
      class: 'icon-button',
      title: 'Copy',
      'aria-label': `Copy ${text}`,
      onClick: async () => {
        try {
          await navigator.clipboard.writeText(text);
          window.Beacon.toast('Copied');
        } catch {
          window.Beacon.toast('Windows did not allow copying. Select the text instead.');
        }
      },
    }, icon('copy'));

  Object.assign(window.Beacon, { h, icon, formatSize, formatDate, copyButton });
})();

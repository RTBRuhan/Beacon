'use strict';
// Opens the screen named in the address, for screenshots.
(async () => {
  const B = window.Beacon;
  const query = new URLSearchParams(window.location.search);
  if (query.get('theme')) document.documentElement.dataset.theme = query.get('theme');
  await B.ready;
  const pictures = { kind: 'folder', path: 'C:\\Users\\Sam\\Pictures' };
  const row = (name) => [...document.querySelectorAll('[data-path]')].find((e) => e.dataset.path.endsWith(name));
  const scenes = {
    home: () => B.go({ kind: 'home' }),
    browse: async () => { await B.go(pictures); row('Holiday 2026').click(); },
    grid: async () => { await B.saveSettings({ gridView: true }); await B.go(pictures); row('Scans').click(); },
    menu: async () => {
      await B.go(pictures);
      row('Holiday 2026').dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, clientX: 420, clientY: 190 }));
    },
    sheet: async () => { await B.go(pictures); await B.openShareSheet('C:\\Users\\Sam\\Pictures\\Scans'); },
    info: async () => { await B.go(pictures); await B.openConnection('Family Photos'); },
    moving: async () => {
      await B.go(pictures);
      row('Holiday 2026').click();
      document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Delete', bubbles: true }));
    },
    shares: () => B.go({ kind: 'shares' }),
    network: () => B.go({ kind: 'network' }),
    computer: () => B.go({ kind: 'computer', host: 'STUDY-PC' }),
    safety: () => B.go({ kind: 'safety' }),
    settings: () => B.go({ kind: 'settings' }),
  };
  await (scenes[query.get('screen')] || scenes.home)();
})();

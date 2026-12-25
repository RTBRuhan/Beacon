'use strict';
// Sample data for looking at the interface in a normal browser. Never part of the app.
(() => {
  const home = 'C:\\Users\\Sam';
  const day = (n) => Date.UTC(2026, 11, n, 9, 30);
  const entry = (name, extra = {}) => ({
    name, path: `${home}\\Pictures\\${name}`, isDir: false, size: 2400000, modified: day(12), hidden: false, shares: extra.isDir ? [] : null, ...extra,
  });
  const own = (name, level) => ({ name, level, inherited: false });
  const family = own('Family Photos', 'View only');
  const folder = {
    network: false,
    shares: [],
    items: [
      entry('Holiday 2026', { isDir: true, size: 0, shares: [family], modified: day(20) }),
      entry('Scans', { isDir: true, size: 0, modified: day(3) }),
      entry('Work Drop', { isDir: true, size: 0, shares: [own('Work Drop', 'Can edit')], modified: day(22) }),
      entry('Screenshots', { isDir: true, size: 0, modified: day(18) }),
      entry('beach.jpg', { size: 3812000 }),
      entry('birthday video.mp4', { size: 248000000, modified: day(9) }),
      entry('receipt.pdf', { size: 182000, modified: day(21) }),
      entry('shopping list.txt', { size: 640, modified: day(23) }),
    ],
  };
  const share = (name, path, level, risk, riskText, people, extra = {}) =>
    ({ name, path, level, risk, riskText, people, byBeacon: true, expires: null, canChangeToView: level !== 'View only', guest: false, ...extra });
  const shares = [
    share('Old Projects', 'D:\\Old Projects', 'Full control', 'high',
      'Anyone on your network may be able to change or delete these files.',
      [{ name: 'Everyone', level: 'Full control' }], { byBeacon: false }),
    share('Family Photos', `${home}\\Pictures\\Holiday 2026`, 'View only', 'ok', 'Only the listed accounts can get in.',
      [{ name: 'DESKTOP\\Sam', level: 'View only' }, { name: 'DESKTOP\\BeaconGuest', level: 'View only' }], { guest: true }),
    share('Work Drop', `${home}\\Pictures\\Work Drop`, 'Can edit', 'ok', 'Only the listed accounts can get in.',
      [{ name: 'DESKTOP\\Sam', level: 'Can edit' }], { expires: Date.UTC(2026, 11, 24, 12, 0) / 1000 }),
  ];
  const done = async () => ({ cancelled: false, error: null, warnings: [] });

  window.api = {
    start: async () => ({
      places: ['Desktop', 'Documents', 'Downloads', 'Pictures', 'Music', 'Videos']
        .map((name) => ({ name, path: `${home}\\${name}`, kind: name.toLowerCase() })),
      drives: [
        { name: 'Windows (C:)', path: 'C:\\', kind: 'disk', total: 512e9, free: 187e9 },
        { name: 'Data (D:)', path: 'D:\\', kind: 'disk', total: 2000e9, free: 1240e9 },
        { name: '\\\\STUDY-PC\\Media (Z:)', path: 'Z:\\', kind: 'network', total: 0, free: 0 },
      ],
      settings: { showHidden: false, gridView: false, addedComputers: ['nas'] },
      computer: 'DESKTOP',
    }),
    listFolder: async () => folder,
    newFolder: async () => `${home}\\Pictures\\New folder`,
    affected: async () => [{ name: 'Family Photos', path: `${home}\\Pictures\\Holiday 2026` }],
    rename: async (path) => path,
    paste: async () => ({ done: 1, skipped: [], failed: [], remaining: [] }),
    remove: async () => null,
    open: async () => null,
    listShares: async () => shares,
    shareOptions: async () => ({ refusal: null, suggestedName: 'Scans', existing: [], guestExists: true, guestBlocked: null, guestReach: ['Old Projects'] }),
    perform: done,
    safety: async () => ({
      networks: [{ name: 'Home Wi-Fi', category: 'private' }],
      firewallAllowed: true, smb1Off: true, guestOff: true,
      risky: shares.filter((s) => s.risk !== 'ok'), guestExists: true, guestBlocked: false, guestReach: ['Old Projects'],
    }),
    connection: async () => ({ computer: 'DESKTOP', addresses: ['192.168.1.20'], user: 'DESKTOP\\Sam' }),
    guestPassword: async () => 'Sample-Only-Text-1',
    computers: async () => [
      { host: 'STUDY-PC', ip: '192.168.1.31' }, { host: 'LIVING-ROOM', ip: '192.168.1.44' }, { host: 'nas', ip: '' },
    ],
    computerShares: async () => ({ needsSignIn: false, shares: ['Media', 'Documents', 'Printer scans'] }),
    signIn: async () => null,
    saveSettings: async () => null,
  };
})();

'use strict';
// This PC, Shared by me, the network, Safety and Settings.
(() => {
  const B = window.Beacon;
  const { h, icon, formatSize } = B;

  const emptyState = (iconName, title, detail, action) => h('div', { class: 'empty' },
    icon(iconName, 'large'), h('h3', {}, title), detail && h('p', {}, detail), action);

  const loading = (message) => h('div', { class: 'empty' }, h('div', { class: 'spinner' }), h('p', {}, message));

  // Shows a spinner, then the screen built from the loaded data, or the error.
  const loaded = (message, load, build) => {
    const holder = h('div', { class: 'screen' }, loading(message));
    load().then(
      (data) => holder.replaceChildren(...[build(data)].flat(Infinity).filter(Boolean)),
      (error) => holder.replaceChildren(emptyState('warning', 'Something went wrong', error.message,
        h('button', { onClick: () => B.renderContent() }, 'Try again'))),
    );
    return holder;
  };

  const usage = (drive) => {
    if (!drive.total) return drive.kind === 'network' ? 'Network drive' : 'No size information';
    return `${formatSize(drive.free)} free of ${formatSize(drive.total)}`;
  };

  const card = (iconName, title, detail, onClick, extra) => h('button', { class: 'card', onClick },
    icon(iconName, 'card-icon'), h('span', {}, h('strong', {}, title), h('small', {}, detail)), extra);

  const home = () => {
    const { drives, places } = B.state;
    const openFolder = (path) => () => B.go({ kind: 'folder', path });
    return h('div', { class: 'screen' },
      h('h2', {}, 'Folders'),
      h('div', { class: 'cards' }, places.map((p) => card(p.kind, p.name, p.path, openFolder(p.path)))),
      h('h2', {}, 'Drives'),
      h('div', { class: 'cards' }, drives.map((d) => {
        const bar = d.total > 0 && h('progress', { max: d.total, value: d.total - d.free, 'aria-label': 'Space used' });
        return card(d.kind === 'network' ? 'network' : 'drive', d.name, usage(d), openFolder(d.path), bar);
      })),
      h('p', { class: 'muted' }, 'Open a folder, right-click it and choose Share.'));
  };

  const RISK = { high: ['High risk', 'bad'], medium: ['Open to view', 'warn'], ok: ['Protected', 'good'] };

  const expiryText = (share) => share.expires
    ? `Turns off ${new Date(share.expires * 1000).toLocaleString(undefined, { weekday: 'short', hour: '2-digit', minute: '2-digit' })}`
    : 'Stays on until you stop it';

  const shareCard = (share) => {
    const [label, tone] = RISK[share.risk];
    return h('article', { class: 'share' },
      h('header', {},
        icon('folder', 'folder-icon'),
        h('div', {}, h('h3', {}, share.name), h('small', { class: 'muted' }, share.path)),
        h('span', { class: `chip ${tone}` }, label)),
      h('p', {}, share.riskText),
      h('ul', { class: 'people' }, share.people.map((p) =>
        h('li', {}, icon('people'), h('span', {}, p.name), h('em', {}, p.level)))),
      h('p', { class: 'muted' }, `${share.byBeacon ? 'Made with Beacon' : 'Made outside Beacon'} · ${expiryText(share)}`),
      h('footer', {},
        h('button', { onClick: () => B.openConnection(share.name) }, 'Connection info'),
        h('button', { onClick: () => B.go({ kind: 'folder', path: share.path }) }, 'Open folder'),
        share.canChangeToView && h('button', { onClick: () => B.makeViewOnly(share.name) }, 'Change to view only'),
        h('button', { class: 'danger-text', onClick: () => B.stopSharing(share.name) }, 'Stop sharing')));
  };

  const shares = () => loaded('Reading your shares…', window.api.listShares, (all) => {
    if (!all.length) {
      return emptyState('people', 'You are not sharing anything',
        'Right-click a folder and choose Share.',
        h('button', { class: 'primary', onClick: () => B.go({ kind: 'home' }) }, 'Choose a folder'));
    }
    const stopAll = async () => {
      const yes = await B.confirm('Stop all sharing made by Beacon?',
        'Shares you made in other ways stay as they are.', 'Stop all');
      if (yes) await B.perform({ type: 'stopAll' }, 'Beacon sharing is off');
    };
    return [
      all.map(shareCard),
      h('button', { class: 'danger', disabled: !all.some((s) => s.byBeacon), onClick: stopAll },
        'Stop all sharing made by Beacon'),
    ];
  });

  const addComputer = async () => {
    const host = await B.prompt('Add a computer by name or address', '', 'Add');
    if (!host) return;
    const addedComputers = [...new Set([...B.state.settings.addedComputers, host])];
    if (await B.saveSettings({ addedComputers })) B.findComputers();
  };

  const network = () => {
    const { computers, searching, networkError } = B.state;
    const toolbar = h('div', { class: 'row' },
      h('button', { onClick: () => B.findComputers(), disabled: searching }, icon('refresh'), 'Search again'),
      h('button', { onClick: addComputer }, 'Add a computer…'));
    let body;
    if (searching) body = loading('Looking for computers on your network…');
    else if (networkError) body = emptyState('warning', 'Could not search the network', networkError);
    else if (!computers.length) {
      body = emptyState('network', 'No computers found',
        'Check they are on, awake and on the same network. You can also add one by name. Searching is off on Public networks.');
    } else {
      body = h('div', { class: 'cards' }, computers.map((c) =>
        card('computer', c.host, c.ip || 'Added or mapped', () => B.go({ kind: 'computer', host: c.host }))));
    }
    return h('div', { class: 'screen' }, toolbar, body);
  };

  const computer = (host) => loaded(`Connecting to ${host}…`, () => window.api.computerShares(host), (result) => {
    if (result.needsSignIn) {
      const signIn = async () => {
        try {
          await window.api.signIn(host);
          B.renderContent();
        } catch (error) {
          B.alert('Could not sign in', error.message);
        }
      };
      return emptyState('shield', `${host} asks you to sign in`,
        'Windows shows its own sign-in box. Beacon never sees your password.',
        h('button', { class: 'primary', onClick: signIn }, 'Sign in…'));
    }
    if (!result.shares.length) return emptyState('folder', 'Nothing is shared', `${host} has no shared folders for you.`);
    return h('div', { class: 'cards' }, result.shares.map((name) =>
      card('folder', name, `On ${host}`, () => B.go({ kind: 'folder', path: `\\\\${host}\\${name}` }))));
  });

  const check = (good, title, detail, action, advanced) => h('div', { class: 'check' },
    h('span', { class: `dot ${good ? 'good' : 'warn'}` }, icon(good ? 'check' : 'warning')),
    h('div', {}, h('strong', {}, title), h('p', {}, detail),
      advanced && h('details', {}, h('summary', {}, 'Advanced details'), h('small', {}, advanced))),
    action);

  const guestCard = (report) => {
    const password = h('div', { class: 'row' });
    const show = async () => {
      try {
        const value = await window.api.guestPassword();
        password.replaceChildren(value ? h('code', {}, value) : h('small', {}, 'Not saved here. Make a new password.'),
          ...(value ? [B.copyButton(value)] : []));
      } catch (error) {
        B.alert('Cannot read the password', error.message);
      }
    };
    const remake = async () => {
      if (await B.confirm('Make a new password?', 'Devices using the old password will have to type the new one.', 'New password')) {
        await B.perform({ type: 'newGuestPassword' }, 'The guest has a new password');
      }
    };
    const drop = async () => {
      if (await B.confirm('Delete the guest account?', 'Devices using it lose access. Your files stay.', 'Delete', { danger: true })) {
        await B.perform({ type: 'deleteGuest' }, 'Guest account deleted');
      }
    };
    const create = async () => {
      if (report.guestReach.length && !await B.confirm('Create the guest account?',
        B.guestReachText(report.guestReach), 'Create anyway')) return;
      await B.perform({ type: 'createGuest' }, 'Guest account created');
    };
    const reach = report.guestReach.length > 0 && h('p', { class: 'notice warn' }, B.guestReachText(report.guestReach));
    let body;
    if (report.guestBlocked) {
      body = h('p', {}, 'An account called BeaconGuest exists that Beacon did not make, so Beacon leaves it alone.');
    } else if (report.guestExists) {
      body = [h('p', {}, 'User name: BeaconGuest. It cannot sign in to this PC at the keyboard. It reaches folders you share with it, and any share open to every account.'),
        reach,
        password,
        h('div', { class: 'row' }, h('button', { onClick: show }, 'Show password'),
          h('button', { onClick: remake }, 'New password'),
          h('button', { class: 'danger-text', onClick: drop }, 'Delete'))];
    } else {
      body = [h('p', {}, 'A limited account with its own password, so you never hand out your Windows password.'),
        reach,
        h('div', { class: 'row' }, h('button', { class: 'primary', onClick: create },
          icon('shield'), 'Create guest account'))];
    }
    return h('section', { class: 'panel-card' }, h('h3', {}, 'Guest account'), body);
  };

  const removeEverything = async () => {
    const yes = await B.confirm('Remove everything Beacon changed?',
      'Stops Beacon shares, removes its folder permissions and timers, deletes the guest account and undoes its firewall change. Your files and your other shares stay.',
      'Remove everything', { danger: true });
    if (yes) await B.perform({ type: 'removeEverything' }, 'Everything Beacon changed has been removed');
  };

  const safety = () => loaded('Checking this PC…', window.api.safety, (report) => {
    const isPublic = report.networks.some((n) => n.category === 'public');
    const names = report.networks.map((n) => `${n.name} (${n.category})`).join(', ') || 'Not connected';
    return [
      h('section', { class: 'panel-card' },
        check(!isPublic, isPublic ? 'You are on a Public network' : 'Your network is trusted',
          isPublic ? 'Sharing is off here. Set your home network to Private in Windows Settings.' : names),
        check(report.firewallAllowed,
          report.firewallAllowed ? 'Other devices can reach your shares' : 'Windows Firewall is blocking file sharing',
          report.firewallAllowed ? 'File sharing is allowed on Private networks.' : 'Allow it for Private networks only. You can undo this.',
          !report.firewallAllowed && h('button', { onClick: () => B.perform({ type: 'allowFirewall' }, 'File sharing is allowed on Private networks') }, 'Allow')),
        check(report.smb1Off, report.smb1Off ? 'Old, unsafe sharing method is off' : 'Old, unsafe sharing method is on',
          report.smb1Off ? 'Good. Nothing to do.' : 'Turn it off in Windows Features.', null, 'SMB 1.0/CIFS file sharing support.'),
        check(report.guestOff, report.guestOff ? 'Anonymous guest access is off' : 'Windows’ Guest account is on',
          report.guestOff ? 'People must use a user name and password.' : 'Turn off the built-in Guest account in Windows.'),
        check(!report.risky.length,
          report.risky.length ? `${report.risky.length} share(s) are open to everyone` : 'No share is open to everyone',
          report.risky.length ? report.risky.map((s) => s.name).join(', ') : 'Every share asks for a known account.',
          report.risky.length > 0 && h('button', { onClick: () => B.go({ kind: 'shares' }) }, 'Review'))),
      guestCard(report),
      h('section', { class: 'panel-card' },
        h('h3', {}, 'Remove everything Beacon changed'),
        h('p', {}, 'Deleting Beacon.exe does not stop sharing. Use this first.'),
        h('div', { class: 'row' }, h('button', { class: 'danger', onClick: removeEverything }, 'Remove everything…'))),
    ];
  });

  const toggle = (label, detail, checked, onChange) => h('label', { class: 'setting' },
    h('span', {}, h('strong', {}, label), h('small', {}, detail)),
    h('input', { type: 'checkbox', class: 'switch', role: 'switch', checked, onChange: (e) => onChange(e.target.checked) }));

  const settings = () => {
    const current = B.state.settings;
    const drop = async (host) => {
      await B.saveSettings({ addedComputers: current.addedComputers.filter((h2) => h2 !== host) });
      B.renderContent();
    };
    return h('div', { class: 'screen' },
      h('section', { class: 'panel-card' },
        toggle('Show hidden files', 'Includes Windows system files.', current.showHidden, (v) => B.saveSettings({ showHidden: v })),
        toggle('Grid view', 'Show files as large tiles.', current.gridView, (v) => B.saveSettings({ gridView: v }))),
      h('section', { class: 'panel-card' },
        h('h3', {}, 'Added computers'),
        current.addedComputers.length
          ? current.addedComputers.map((host) => h('div', { class: 'row spread' }, h('span', {}, host),
              h('button', { onClick: () => drop(host) }, 'Remove')))
          : h('p', { class: 'muted' }, 'None.')),
      h('p', { class: 'muted' }, 'Beacon keeps everything in the beacon-data folder beside the program. Colours follow Windows.'));
  };

  Object.assign(B, { emptyState, loading, screens: { home, shares, network, computer, safety, settings } });
})();

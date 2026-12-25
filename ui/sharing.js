'use strict';
// The share sheet, connection details, and running changes that need Windows permission.
(() => {
  const B = window.Beacon;
  const { h, icon, copyButton } = B;

  // Runs one change. Returns true only when it completed.
  const perform = async (action, done) => {
    const release = B.busy('Waiting for Windows permission…');
    let outcome;
    try {
      outcome = await window.api.perform(action);
    } catch (error) {
      B.alert('That did not work', error.message);
      return false;
    } finally {
      release();
    }
    if (outcome.cancelled) {
      B.toast('Cancelled. Nothing was changed.');
      return false;
    }
    await B.refresh();
    const problems = [outcome.error, ...outcome.warnings].filter(Boolean);
    if (problems.length) B.alert('Something did not finish', problems.join('\n'));
    else if (done) B.toast(done);
    return !outcome.error;
  };

  const choice = (name, value, title, detail, checked, onChange) =>
    h('label', { class: 'choice' },
      h('input', { type: 'radio', name, value, checked, onChange: () => onChange(value) }),
      h('span', {}, h('strong', {}, title), h('small', {}, detail)));

  const summaryOf = (folder, form) => {
    const who = form.who === 'onlyMe' ? 'People who sign in with your Windows account'
      : 'People using your Windows sign-in or the Beacon guest password';
    const what = form.level === 'view' ? 'can open and copy' : 'can open, change, add and delete';
    const until = { never: 'until you stop sharing', inOneHour: 'for one hour', endOfDay: 'until midnight tonight' };
    return `${who} ${what} the files in “${folder}” on your home or office network, ${until[form.expiry]}.`;
  };

  // The guest is an ordinary account, so shares open to every account are open to it too.
  const guestReachText = (names) =>
    `The guest can also open these shares you already have: “${names.join('”, “')}”. To prevent that, change them in Shared by me first.`;

  const openShareSheet = async (path) => {
    let options;
    try {
      options = await window.api.shareOptions(path);
    } catch (error) {
      B.alert('Cannot share right now', error.message);
      return;
    }
    const folder = path.split('\\').filter(Boolean).pop() || path;
    if (options.refusal) {
      const box = B.sheet(`Share “${folder}”`,
        h('div', { class: 'notice warn' }, icon('warning'), h('p', {}, options.refusal)),
        [h('button', { class: 'primary', onClick: () => box.close() }, 'Close')]);
      return;
    }

    const form = {
      name: options.suggestedName,
      level: 'view',
      who: options.guestExists ? 'meAndGuest' : 'onlyMe',
      expiry: 'never',
    };
    const summary = h('p', { class: 'summary' });
    const reach = h('p', { class: 'notice warn' });
    const update = () => {
      summary.textContent = summaryOf(folder, form);
      reach.hidden = form.who !== 'meAndGuest' || !options.guestReach.length;
      reach.textContent = guestReachText(options.guestReach);
    };
    const set = (key) => (value) => {
      form[key] = value;
      update();
    };
    const guestDetail = options.guestBlocked
      || (options.guestExists
        ? 'Give phones and other PCs the guest password, not your own.'
        : 'Creates a limited account with its own password for phones and other PCs.');

    const content = [
      options.existing.length > 0 && h('div', { class: 'notice' },
        h('p', {}, `This folder is already shared as “${options.existing.join('”, “')}”. This adds another share.`)),
      h('label', { class: 'field' }, h('span', {}, 'Name others will see'),
        h('input', { type: 'text', value: form.name, maxLength: 80, spellcheck: false, autofocus: true,
          onInput: (event) => { form.name = event.target.value; } })),
      h('fieldset', {}, h('legend', {}, 'What can they do?'),
        h('div', { class: 'pair' },
          choice('level', 'view', 'View only', 'Open and copy', true, set('level')),
          choice('level', 'edit', 'Can edit', 'Also change and delete', false, set('level')))),
      h('fieldset', {}, h('legend', {}, 'Who can get in?'),
        choice('who', 'onlyMe', 'Only my sign-in', 'Your Windows user name and password.',
          form.who === 'onlyMe', set('who')),
        !options.guestBlocked && choice('who', 'meAndGuest', 'My sign-in + Beacon guest', guestDetail,
          form.who === 'meAndGuest', set('who')),
        options.guestBlocked && h('small', {}, options.guestBlocked)),
      h('label', { class: 'field inline' }, h('span', {}, 'Turn off'),
        h('select', { onChange: (event) => set('expiry')(event.target.value) },
          h('option', { value: 'never' }, 'Never'),
          h('option', { value: 'inOneHour' }, 'In 1 hour'),
          h('option', { value: 'endOfDay' }, 'End of today'))),
      reach,
      summary,
    ];
    update();

    const share = async () => {
      const name = form.name.trim();
      if (!name) {
        B.toast('Give the share a name.');
        return;
      }
      const createGuest = form.who === 'meAndGuest' && !options.guestExists;
      box.close();
      const completed = await perform(
        { type: 'share', path, ...form, name, createGuest }, `“${name}” is now shared`);
      if (completed) await openConnection(name);
    };
    const box = B.sheet(`Share “${folder}”`, content, [
      h('button', { onClick: () => box.close() }, 'Cancel'),
      h('button', { class: 'primary', onClick: share }, icon('shield'), 'Share'),
    ]);
  };

  const row = (label, value) =>
    h('div', { class: 'info-row' }, h('span', {}, label), h('code', {}, value), copyButton(value));

  const passwordRow = () => {
    const holder = h('div', { class: 'info-row' }, h('span', {}, 'Password'));
    const show = h('button', {
      class: 'link',
      onClick: async () => {
        try {
          const password = await window.api.guestPassword();
          if (password) show.replaceWith(h('code', {}, password), copyButton(password));
          else show.replaceWith(h('small', {}, 'Not saved here. Make a new password on the Safety screen.'));
        } catch (error) {
          B.alert('Cannot read the password', error.message);
        }
      },
    }, 'Show password');
    holder.append(show);
    return holder;
  };

  const openConnection = async (name) => {
    let connection;
    let share;
    try {
      [connection, share] = await Promise.all([
        window.api.connection(),
        window.api.listShares().then((all) => all.find((s) => s.name === name)),
      ]);
    } catch (error) {
      B.alert('Cannot show connection details', error.message);
      return;
    }
    const address = connection.addresses[0] || connection.computer;
    const content = [
      h('h3', {}, 'Address'),
      row('Windows PC', `\\\\${connection.computer}\\${name}`),
      row('Phone app', `smb://${address}/${name}`),
      h('h3', {}, 'Sign in with'),
      share?.guest
        ? [row('User name', 'BeaconGuest'), passwordRow()]
        : [row('User name', connection.user),
           h('p', { class: 'muted' }, 'Use your Windows account password. A PIN will not work.')],
      h('h3', {}, 'On a phone'),
      h('ol', {},
        h('li', {}, 'Connect the phone to the same Wi-Fi.'),
        h('li', {}, 'iPhone: open Files, tap ••• then Connect to Server. Android: open a file app that supports network shares and add one.'),
        h('li', {}, 'Type the phone address, then the user name and password.')),
    ];
    const box = B.sheet(`Connect to “${name}”`, content, [
      h('button', { class: 'primary', autofocus: true, onClick: () => box.close() }, 'Done'),
    ]);
  };

  const stopSharing = async (name) => {
    const yes = await B.confirm('Stop sharing?', `Other devices will lose access to “${name}” straight away. The files stay where they are.`, 'Stop sharing');
    if (yes) await perform({ type: 'unshare', names: [name] }, `Stopped sharing “${name}”`);
  };

  const makeViewOnly = async (name) => {
    const yes = await B.confirm('Change to view only?',
      `“${name}” will no longer be open to everyone. Your sign-in and accounts listed by name keep view access; anyone else loses access.`,
      'Change');
    if (yes) await perform({ type: 'viewOnly', name }, `“${name}” is now view only`);
  };

  Object.assign(B, { guestReachText, perform, openShareSheet, openConnection, stopSharing, makeViewOnly });
})();

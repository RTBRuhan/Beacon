'use strict';
// The only file that talks to the program behind the window.
(() => {
  const { invoke } = window.__TAURI__.core;

  // Errors arrive as a string or as { code, message }; callers always get the second form.
  const call = (command, args) =>
    invoke(command, args).catch((error) => {
      throw typeof error === 'string' ? { code: 'other', message: error } : error;
    });

  window.api = {
    start: () => call('start'),
    listFolder: (path) => call('list_folder', { path }),
    newFolder: (parent, name) => call('new_folder', { parent, name }),
    affected: (paths) => call('affected_shares', { paths }),
    rename: (path, name) => call('rename_item', { path, name }),
    paste: (sources, folder, cut) => call('paste_items', { sources, folder, cut }),
    remove: (paths, confirmed) => call('delete_items', { paths, confirmed }),
    open: (path, confirmed) => call('open_item', { path, confirmed }),
    listShares: () => call('list_shares'),
    shareOptions: (path) => call('share_options', { path }),
    perform: (action) => call('perform', { action }),
    safety: () => call('safety'),
    connection: () => call('connection'),
    guestPassword: () => call('guest_password'),
    computers: () => call('computers'),
    computerShares: (host) => call('computer_shares', { host }),
    signIn: (host) => call('sign_in', { host }),
    saveSettings: (settings) => call('save_settings', { settings }),
  };
})();

/** JAK Shield extension options — persist settings to chrome.storage.sync. */
const DEFAULTS = { apiBaseUrl: 'http://localhost:4100', apiKey: '', policyMode: 'general', blockNavigations: false };

const els = {
  apiBaseUrl: document.getElementById('apiBaseUrl'),
  apiKey: document.getElementById('apiKey'),
  policyMode: document.getElementById('policyMode'),
  blockNavigations: document.getElementById('blockNavigations'),
  status: document.getElementById('status'),
};

(async function load() {
  const s = await chrome.storage.sync.get(DEFAULTS);
  els.apiBaseUrl.value = s.apiBaseUrl;
  els.apiKey.value = s.apiKey;
  els.policyMode.value = s.policyMode;
  els.blockNavigations.checked = !!s.blockNavigations;
})();

document.getElementById('save').addEventListener('click', async () => {
  const settings = {
    apiBaseUrl: els.apiBaseUrl.value.trim() || DEFAULTS.apiBaseUrl,
    apiKey: els.apiKey.value.trim(),
    policyMode: els.policyMode.value,
    blockNavigations: !!els.blockNavigations.checked,
  };
  await chrome.storage.sync.set(settings);
  els.status.textContent = 'Saved.';
  setTimeout(() => (els.status.textContent = ''), 2000);
});
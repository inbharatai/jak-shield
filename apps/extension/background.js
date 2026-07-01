/**
 * JAK Shield extension background service worker (Manifest V3).
 *
 * On navigation, scans the destination URL via the JAK Shield API and badges
 * the tab with the verdict. If the user enabled "block navigations" in options
 * and the verdict is BLOCK, redirects the tab to a local interstitial
 * (warning.html) carrying the signed case so the user can review + proceed.
 *
 * Verdicts are cached per URL in chrome.storage.session so repeated navigations
 * don't re-hit the API within the session. Errors badge the tab gray + log.
 */
import { scanArtifact, verdictBadge } from './api.js';

const ONE_HOUR_MS = 60 * 60 * 1000;

chrome.runtime.onInstalled.addListener(() => {
  console.info('JAK Shield extension installed. Configure the API base URL in Options.');
});

// Badge every top-level navigation. webNavigation.onBeforeNavigate fires before
// the network request, but the API scan is async — we scan + badge on
// onCompleted so the badge reflects the loaded page (and avoids racing the
// redirect). For blocking, we use onBeforeNavigate + a cached verdict.
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return; // top frame only
  const url = details.url;
  if (!url || url.startsWith('chrome://') || url.startsWith('chrome-extension://')) return;
  const { blockNavigations } = await chrome.storage.sync.get({ blockNavigations: false });
  if (!blockNavigations) return;
  const cached = await cachedVerdict(url);
  if (cached?.recommendedAction === 'block') {
    await chrome.tabs.update(details.tabId, { url: chrome.runtime.getURL(`warning.html?url=${encodeURIComponent(url)}`) });
  }
});

chrome.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const url = details.url;
  if (!url || url.startsWith('chrome://') || url.startsWith('chrome-extension://') || url.startsWith('about:')) {
    await chrome.action.setBadgeText({ tabId: details.tabId, text: '' });
    return;
  }
  await badgeTab(details.tabId, url);
});

async function badgeTab(tabId, url) {
  try {
    const riskCase = await scanArtifact({ kind: 'url', url });
    await cacheVerdict(url, riskCase);
    const badge = verdictBadge(riskCase);
    await chrome.action.setBadgeText({ tabId, text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
    await chrome.action.setTitle({ tabId, title: `JAK Shield: ${badge.label} (score ${riskCase.score?.toFixed?.(2) ?? riskCase.score})` });
    await chrome.storage.session.set({ [`tab:${tabId}`]: { url, riskCase, at: Date.now() } });
  } catch (err) {
    await chrome.action.setBadgeText({ tabId, text: '·' });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#7f8c8d' });
    await chrome.action.setTitle({ tabId, title: `JAK Shield: unavailable (${err.message})` });
    console.warn('scan failed for', url, err.message);
  }
}

async function cachedVerdict(url) {
  const key = `verdict:${url}`;
  const { [key]: entry } = await chrome.storage.session.get(key);
  if (entry && Date.now() - entry.at < ONE_HOUR_MS) return entry.riskCase;
  return null;
}
async function cacheVerdict(url, riskCase) {
  await chrome.storage.session.set({ [`verdict:${url}`]: { riskCase, at: Date.now() } });
}

// Re-badge when the user switches tabs (so the popup + badge match the active tab).
chrome.tabs.onActivated.addListener(async (activeInfo) => {
  const { [`tab:${activeInfo.tabId}`]: entry } = await chrome.storage.session.get(`tab:${activeInfo.tabId}`);
  if (entry) {
    const badge = verdictBadge(entry.riskCase);
    await chrome.action.setBadgeText({ tabId: activeInfo.tabId, text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ tabId: activeInfo.tabId, color: badge.color });
  }
});
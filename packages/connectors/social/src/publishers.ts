/**
 * Real social-network publishers — no mocks, no fake "published (stub)".
 *
 * Each network publishes via its real, documented, authenticated API when the
 * operator has connected credentials (env-gated, same honest pattern as the
 * Stripe webhook + Open Corporates provider). When credentials are absent the
 * publisher returns an honest `social_not_configured` error and the connector
 * layer surfaces it — it NEVER claims a publish that did not happen.
 *
 *   - Twitter/X: POST https://api.x.com/2/tweets  (Bearer user access token)
 *   - LinkedIn:  POST https://api.linkedin.com/rest/posts (Bearer + author URN)
 *   - Facebook:  POST https://graph.facebook.com/{page}/feed (page access token)
 *   - Instagram: no text-only post API exists (Instagram requires a media
 *     container + a creator/business token). A text draft is honestly rejected
 *     rather than fake-published.
 *
 * The OAuth *flow* (app registration, authorization-code dance, token refresh)
 * is deployment infrastructure the operator runs to obtain the tokens — same
 * relationship as STRIPE_WEBHOOK_SECRET being set by the operator. We consume
 * the token and make the real call; we do not pretend to publish without it.
 *
 * `fetchImpl` is injectable so unit tests run no network against the real API
 * response shapes.
 */
import type { ToolExecutionResult } from '@jak-shield/shared';
import { getConnectorCredential } from '@jak-shield/core';

export type SocialNetwork = 'twitter' | 'linkedin' | 'facebook' | 'instagram';

export interface PublishInput {
  network: SocialNetwork;
  text: string;
}

export interface PublishResult {
  ok: boolean;
  postId?: string;
  url?: string;
  error?: string;
}

export interface PublishOptions {
  fetchImpl?: typeof globalThis.fetch;
  /** Request timeout. Default 10 s. */
  timeoutMs?: number;
}

const DEFAULT_TIMEOUT = 10_000;

async function timedFetch(
  fetchImpl: typeof globalThis.fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Resolve a per-tenant connector credential by name (review item 3). Secrets
 * (access tokens, page ids, author URNs) MUST come through the credential
 * runtime so a hosted tenant uses ITS OWN stored social credentials, not the
 * platform operator's process-wide `process.env` secret. Returns null when
 * unset/empty (honest not-configured).
 */
function cred(name: string): string | null {
  const v = getConnectorCredential(name);
  return v && v.trim() ? v.trim() : null;
}

/**
 * Read a non-secret configuration default (API version strings) directly from
 * `process.env`. These are not tenant-scoped secrets — they are operator
 * configuration that is identical across tenants on a given deployment.
 */
function env(name: string): string | null {
  const v = process.env[name];
  return v && v.trim() ? v.trim() : null;
}

async function publishTwitter(text: string, fetchImpl: typeof globalThis.fetch, timeoutMs: number): Promise<PublishResult> {
  const token = cred('SOCIAL_TWITTER_ACCESS_TOKEN');
  if (!token) return notConfigured('twitter', 'SOCIAL_TWITTER_ACCESS_TOKEN');
  try {
    const res = await timedFetch(fetchImpl, 'https://api.x.com/2/tweets', {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ text }),
    }, timeoutMs);
    if (!res.ok) return httpError('twitter', res);
    const json = (await res.json()) as { data?: { id?: string } };
    const id = json.data?.id;
    return id
      ? { ok: true, postId: id, url: `https://x.com/i/web/status/${id}` }
      : { ok: false, error: 'twitter: empty response id' };
  } catch (e) {
    return { ok: false, error: `twitter: ${(e as Error).message}` };
  }
}

async function publishLinkedIn(text: string, fetchImpl: typeof globalThis.fetch, timeoutMs: number): Promise<PublishResult> {
  const token = cred('SOCIAL_LINKEDIN_ACCESS_TOKEN');
  const author = cred('SOCIAL_LINKEDIN_AUTHOR_URN');
  if (!token || !author) return notConfigured('linkedin', 'SOCIAL_LINKEDIN_ACCESS_TOKEN + SOCIAL_LINKEDIN_AUTHOR_URN');
  const version = env('SOCIAL_LINKEDIN_VERSION') ?? '202511';
  try {
    const res = await timedFetch(fetchImpl, 'https://api.linkedin.com/rest/posts', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        'X-Restli-Protocol-Version': '2.0.0',
        'LinkedIn-Version': version,
      },
      body: JSON.stringify({
        author,
        commentary: text,
        visibility: 'PUBLIC',
        distribution: { feedDistribution: 'MAIN_FEED', targetEntities: [], thirdPartyDistributionChannels: [] },
        lifecycleState: 'PUBLISHED',
        isReshareDisabledByAuthor: false,
      }),
    }, timeoutMs);
    if (!res.ok) return httpError('linkedin', res);
    // LinkedIn returns the post id in the `x-restli-id` response header.
    const id = res.headers.get('x-restli-id') ?? undefined;
    return { ok: true, postId: id, url: id ? `https://www.linkedin.com/feed/update/${id}` : undefined };
  } catch (e) {
    return { ok: false, error: `linkedin: ${(e as Error).message}` };
  }
}

async function publishFacebook(text: string, fetchImpl: typeof globalThis.fetch, timeoutMs: number): Promise<PublishResult> {
  const pageId = cred('SOCIAL_FACEBOOK_PAGE_ID');
  const token = cred('SOCIAL_FACEBOOK_PAGE_ACCESS_TOKEN');
  if (!pageId || !token) return notConfigured('facebook', 'SOCIAL_FACEBOOK_PAGE_ID + SOCIAL_FACEBOOK_PAGE_ACCESS_TOKEN');
  const apiVersion = env('SOCIAL_FACEBOOK_API_VERSION') ?? 'v21.0';
  try {
    const url = `https://graph.facebook.com/${apiVersion}/${encodeURIComponent(pageId)}/feed`;
    const res = await timedFetch(fetchImpl, url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: text, access_token: token }),
    }, timeoutMs);
    if (!res.ok) return httpError('facebook', res);
    const json = (await res.json()) as { id?: string };
    // Facebook returns "{pageId}_{postId}" — split for the permalink.
    const fullId = json.id ?? '';
    const postId = fullId.split('_')[1] ?? fullId;
    return {
      ok: true,
      postId: fullId,
      url: postId ? `https://www.facebook.com/${encodeURIComponent(pageId)}/posts/${encodeURIComponent(postId)}` : undefined,
    };
  } catch (e) {
    return { ok: false, error: `facebook: ${(e as Error).message}` };
  }
}

function publishInstagram(): PublishResult {
  // Instagram has no text-only post surface — the Graph API requires a media
  // container (image/video) plus a creator/business token, then a two-step
  // container→publish flow. A text draft cannot be published there. This is an
  // honest rejection of an unsupported shape, not a stub.
  return {
    ok: false,
    error:
      'instagram: text-only posts are not supported by the Instagram Graph API (a media container + creator token is required). Attach media or use a different network.',
  };
}

function notConfigured(network: string, envVars: string): PublishResult {
  return {
    ok: false,
    error: `social_not_configured: ${network} publish is not wired — set ${envVars} (obtained via the network's OAuth flow) to enable real publish. No post was created.`,
  };
}

async function httpError(network: string, res: Response): Promise<PublishResult> {
  let detail = '';
  try {
    detail = await res.text();
  } catch {
    detail = '';
  }
  return { ok: false, error: `${network}: HTTP ${res.status} ${detail.slice(0, 200)}` };
}

/** Publish `text` to `network` via the real authenticated API. Honest
 *  not-configured / failure results; never a fake success. */
export async function publishToNetwork(input: PublishInput, opts: PublishOptions = {}): Promise<PublishResult> {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT;
  const text = (input.text ?? '').trim();
  if (!text) return { ok: false, error: 'social: empty post text' };
  switch (input.network) {
    case 'twitter':
      return publishTwitter(text, fetchImpl, timeoutMs);
    case 'linkedin':
      return publishLinkedIn(text, fetchImpl, timeoutMs);
    case 'facebook':
      return publishFacebook(text, fetchImpl, timeoutMs);
    case 'instagram':
      return publishInstagram();
    default:
      return { ok: false, error: `social: unknown network "${input.network}"` };
  }
}

/** Adapt a `PublishResult` to the connector `ToolExecutionResult` shape. */
export function toToolResult(r: PublishResult): ToolExecutionResult {
  if (r.ok) {
    return {
      success: true,
      data: JSON.stringify({ postId: r.postId ?? null, url: r.url ?? null }),
    };
  }
  return { success: false, error: r.error ?? 'social: publish failed' };
}
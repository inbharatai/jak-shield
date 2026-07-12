import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

describe('SheetJS supply-chain source', () => {
  it('pins the patched official CDN build instead of the abandoned npm release line', () => {
    const packageJson = JSON.parse(
      readFileSync(new URL('../../../package.json', import.meta.url), 'utf8'),
    ) as { dependencies?: Record<string, string> };

    expect(packageJson.dependencies?.xlsx).toBe(
      'https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz',
    );
  });
});

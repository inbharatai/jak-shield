from pathlib import Path

path = Path('.github/workflows/package.yml')
text = path.read_text(encoding='utf-8')
replacements = {
    'actions/checkout@v4': 'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2',
    'actions/setup-node@v4': 'actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4',
    'actions/cache@v4': 'actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830 # v4',
    'actions/upload-artifact@v4': 'actions/upload-artifact@4cec3d8aa04e39d1a68397de0c4cd6fb9dce8ec1 # v4.6.1',
}
for old, new in replacements.items():
    if old not in text:
        raise SystemExit(f'missing expected action reference: {old}')
    text = text.replace(old, new)
text = text.replace(
    '# secrets, no OIDC. Actions are major-version pinned (@v4) rather than\n'
    '# commit-SHA-pinned: this workflow uses NO secrets, so the marginal supply-chain\n'
    '# benefit of SHA-pinning does not justify the maintenance cost of manual bump\n'
    '# tracking (Dependabot keeps @v4 current). This is the documented trade-off.',
    '# secrets, no OIDC. Every third-party action is pinned to an immutable commit SHA\n'
    '# with a version comment. Dependabot keeps the pins current through reviewed PRs.',
)
path.write_text(text, encoding='utf-8')

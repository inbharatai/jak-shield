'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

const LINKS: { href: string; label: string }[] = [
  { href: '/jak-shield', label: 'Overview' },
  { href: '/jak-shield/features', label: 'Features' },
  { href: '/jak-shield/download', label: 'Download' },
  { href: '/jak-shield/docs', label: 'Docs' },
  { href: '/jak-shield/early-tester-guide', label: 'Early testers' },
  { href: '/jak-shield/faq', label: 'FAQ' },
];

export function MarketingNav() {
  const pathname = usePathname() ?? '/jak-shield';
  return (
    <header className="marketing-topbar">
      <Link href="/jak-shield" className="brand">
        <strong>JAK Shield</strong>
        <span className="muted">Antivirus for AI Agents</span>
      </Link>
      <nav className="marketing-links">
        {LINKS.map((l) => {
          const active = pathname === l.href || (l.href !== '/jak-shield' && pathname.startsWith(l.href));
          return (
            <Link key={l.href} href={l.href} className={active ? 'active' : ''}>
              {l.label}
            </Link>
          );
        })}
        <a className="cta" href="https://github.com/inbharatai/jak-shield" rel="noreferrer" target="_blank">
          View GitHub
        </a>
      </nav>
    </header>
  );
}
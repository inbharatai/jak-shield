'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

const LINKS: { href: string; label: string }[] = [
  { href: '/app', label: 'Overview' },
  { href: '/app/connections', label: 'Connections' },
  { href: '/app/activity', label: 'Activity' },
  { href: '/app/approvals', label: 'Approvals' },
  { href: '/app/settings', label: 'Settings' },
];

export function AppNav() {
  const pathname = usePathname() ?? '/app';
  return (
    <nav className="app-nav">
      {LINKS.map((l) => {
        const active = pathname === l.href || (l.href !== '/app' && pathname.startsWith(l.href));
        return (
          <Link key={l.href} href={l.href} className={active ? 'active' : ''}>
            {l.label}
          </Link>
        );
      })}
    </nav>
  );
}
'use client';

import { usePathname } from 'next/navigation';
import type { ReactNode } from 'react';
import { Nav } from './nav';
import { MarketingNav } from './marketing-nav';
import { AppNav } from './app-nav';

const AUTH_PATHS = ['/login', '/signup', '/invite'];

function chromeFor(pathname: string): 'marketing' | 'app' | 'saas' | 'auth' {
  if (AUTH_PATHS.some((p) => pathname.startsWith(p))) return 'auth';
  if (pathname === '/jak-shield' || pathname.startsWith('/jak-shield/')) return 'marketing';
  if (pathname === '/app' || pathname.startsWith('/app/')) return 'app';
  return 'saas';
}

export function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname() ?? '/';
  const chrome = chromeFor(pathname);

  if (chrome === 'auth') {
    return <main className="auth-shell">{children}</main>;
  }

  if (chrome === 'marketing') {
    return (
      <div className="layout layout-marketing">
        <MarketingNav />
        <main className="marketing-main">{children}</main>
      </div>
    );
  }

  if (chrome === 'app') {
    return (
      <div className="layout layout-app">
        <header className="topbar">
          <strong>JAK Shield</strong>
          <span className="muted">local protection</span>
        </header>
        <div className="content">
          <AppNav />
          <main>{children}</main>
        </div>
      </div>
    );
  }

  // Existing SaaS dashboard chrome — unchanged.
  return (
    <div className="layout">
      <header className="topbar">
        <strong>JAK Shield</strong>
        <span className="muted">universal MCP security gateway</span>
      </header>
      <div className="content">
        <Nav />
        <main>{children}</main>
      </div>
    </div>
  );
}
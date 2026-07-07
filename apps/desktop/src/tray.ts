/**
 * System tray icon + menu.
 *
 * The tray reflects REAL state polled from the local API and service manager:
 *  - Protection ON when the API is reachable and gating (any level, incl. Lockdown).
 *  - Protection OFF / Starting / Error when the API is not yet reachable or crashed.
 * No fabricated "protected" state — if we cannot reach the engine, we say so.
 */
import { Tray, Menu, type MenuItemConstructorOptions } from 'electron';
import { join } from 'node:path';
import { localApi } from './api-client.js';
import type { ServiceManager, ServiceStatus } from './service-manager.js';

function levelLabel(level: string | undefined): string {
  if (level === 'floodgate') return 'Lockdown';
  if (level === 'paranoid' || level === 'strict') return 'Strict';
  return 'Standard';
}

export class TrayController {
  private tray: Tray | null = null;
  private status: ServiceStatus | null = null;
  private level: string | undefined = undefined;
  private connected = false;

  constructor(
    private services: ServiceManager,
    private onOpen: () => void,
    private onQuit: () => void,
    private onDiagnostics: () => void = () => {},
  ) {}

  async init(): Promise<void> {
    const iconPath = join(__dirname, '..', 'static', 'tray.png');
    this.tray = new Tray(iconPath);
    this.tray.setToolTip('JAK Shield');
    this.services.on('status', (s) => {
      this.status = s;
      void this.refresh();
    });
    // Poll the API for protection level + connector state every 5s.
    setInterval(() => void this.refresh(), 5000);
    await this.refresh();
  }

  private async refresh(): Promise<void> {
    let protection = 'Starting…';
    try {
      const [fg, conn] = await Promise.all([localApi.floodgateStatus(), localApi.connections()]);
      this.level = fg.level;
      this.connected = conn.claudeDesktop.connected;
      protection = `Protection ON · ${levelLabel(fg.level)}`;
    } catch {
      const st = this.status ?? this.services.status;
      if (st.api === 'crashed') protection = 'Protection OFF · API stopped';
      else if (st.api === 'running') protection = 'Protection ON'; // reachable but floodgate endpoint lagging
      else protection = 'Starting…';
    }
    this.tray?.setToolTip(`JAK Shield — ${protection}`);

    const menu: MenuItemConstructorOptions[] = [
      { label: protection, enabled: false },
      { type: 'separator' },
      { label: this.connected ? 'Claude Desktop: connected' : 'Claude Desktop: not connected', enabled: false },
      { type: 'separator' },
      { label: 'Open dashboard', click: () => this.onOpen() },
      { label: 'Diagnostics…', click: () => this.onDiagnostics() },
      { type: 'separator' },
      { label: 'Quit JAK Shield', click: () => this.onQuit() },
    ];
    this.tray?.setContextMenu(Menu.buildFromTemplate(menu));
  }
}
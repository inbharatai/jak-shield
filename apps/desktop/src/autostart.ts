/**
 * OS auto-start for the desktop shell.
 *
 * Uses Electron's `app.setLoginItemSettings`, which maps to the Windows
 * registry Run key / macOS LaunchAgent / Linux .desktop autostart entry —
 * no manual registry editing, no fragile shell scripts. Honest platform
 * handling: on platforms that don't support it, the getter returns false.
 */
import { app } from 'electron';

export function setAutoStart(enabled: boolean): void {
  try {
    app.setLoginItemSettings({ openAtLogin: enabled, args: ['--autostarted'] });
  } catch {
    // Unsupported platform — best-effort, no crash.
  }
}

export function getAutoStart(): boolean {
  try {
    return app.getLoginItemSettings().openAtLogin;
  } catch {
    return false;
  }
}
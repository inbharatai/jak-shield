/**
 * Historical bid-pattern analysis — Phase 2 stub. Detecting collusive bidding
 * (same bidders repeatedly, similar prices, shared addresses) requires a
 * historical bid database. Phase 2. Phase 1 returns no signals.
 */
import type { RiskSignal } from '../shared/types.js';
import type { TenderDescriptor } from './tender-parser.js';

export function bidPatternSignals(_d: TenderDescriptor): RiskSignal[] {
  // Phase 2: cluster historical bids by tenant/department, detect repeat
  // winner sets, price clustering, and shared contact addresses.
  return [];
}

export const BID_PATTERN_DISCLAIMER =
  'Historical bid-pattern / collusion analysis was NOT performed (bid history database is Phase 2). ' +
  'Collusive-bidding signals are unavailable in this scan.';
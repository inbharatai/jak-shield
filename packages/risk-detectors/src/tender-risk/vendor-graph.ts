/**
 * Vendor ownership / linkage graph — Phase 2 stub.
 *
 * Detecting shell-company ownership, common directors across "competing"
 * bidders, and vendor links to approving officers requires an external
 * registry (MCA / GST / sanctions / corporate-ownership data). That integration
 * is Phase 2. Phase 1 returns no signals and surfaces the gap via the pack
 * disclaimer so a tender scan never claims "no conflict of interest" when the
 * ownership graph was never queried.
 */
import type { RiskSignal } from '../shared/types.js';
import type { TenderDescriptor } from './tender-parser.js';

export function vendorGraphSignals(_d: TenderDescriptor): RiskSignal[] {
  // Phase 2: resolve vendor name → directors → cross-link to other bidders and
  // to the approving officer via a corporate-ownership registry.
  return [];
}

export const VENDOR_GRAPH_DISCLAIMER =
  'Vendor ownership / director linkage was NOT assessed (corporate-ownership registry integration is Phase 2). ' +
  'The absence of a conflict signal here is not evidence there is no conflict.';
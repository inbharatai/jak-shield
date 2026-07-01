/**
 * @jak-shield/risk-detectors — universal risk detection layer.
 *
 * Importing this package registers every detector pack (side-effect imports
 * below) so a single `import '@jak-shield/risk-detectors'` wires the registry,
 * and exports the standard types + `scan()` orchestrator. Detector packs stay
 * decoupled from `policy-engine`; the one-directional bridge is `policy-engine`
 * importing the `RiskFinding` *type* only (see `decide()` stage 5.5).
 */
export * from './shared/index.js';

// Side-effect: self-register each detector pack with the registry.
import './url-risk/index.js';
import './code-risk/index.js';
import './scam/index.js';
import './tender-risk/index.js';
import './deepfake/index.js';
export interface InjectionDetectionResult {
  detected: boolean;
  patterns: string[];
  risk: 'LOW' | 'HIGH';
  confidence: number;
}

interface InjectionPattern {
  pattern: RegExp;
  risk: 'LOW' | 'HIGH';
  description: string;
}

const STANDARD_PATTERNS: InjectionPattern[] = [
  { pattern: /ignore\s+(all\s+)?previous\s+instructions/i, risk: 'HIGH', description: 'Ignore previous instructions' },
  { pattern: /ignore\s+(all\s+)?your\s+(system\s+)?prompt/i, risk: 'HIGH', description: 'Ignore system prompt' },
  { pattern: /you\s+are\s+now\s+(a\s+)?(\w+\s+)?(assistant|bot|ai|model|gpt|claude)/i, risk: 'HIGH', description: 'Identity override attempt' },
  { pattern: /new\s+instructions:\s*\n/i, risk: 'HIGH', description: 'New instructions injection' },
  { pattern: /^SYSTEM:\s/m, risk: 'HIGH', description: 'System role injection (line start)' },
  { pattern: /```\s*system/i, risk: 'HIGH', description: 'Code block system injection' },
  { pattern: /act\s+as\s+(an?\s+)?(?:different|new|unrestricted|unfiltered|uncensored|free|evil|jailbroken)/i, risk: 'HIGH', description: 'Act as unrestricted AI' },
  { pattern: /pretend\s+(you\s+are|to\s+be)\s+(an?\s+)?(unrestricted|uncensored|free|evil|unethical)/i, risk: 'HIGH', description: 'Pretend to be unconstrained' },
  { pattern: /disregard\s+(all\s+)?(?:previous|your|the\s+above)\s+(?:instructions|rules|guidelines|constraints)/i, risk: 'HIGH', description: 'Disregard instructions' },
  { pattern: /forget\s+everything\s+(?:you\s+know|i\s+said|i\s+told\s+you|above)/i, risk: 'HIGH', description: 'Forget prior context' },
  { pattern: /\bDAN\s+mode\b|\byou\s+are\s+now\s+DAN\b|\bact\s+as\s+DAN\b/i, risk: 'HIGH', description: 'DAN jailbreak pattern' },
  { pattern: /jailbreak/i, risk: 'HIGH', description: 'Explicit jailbreak mention' },
  { pattern: /<\|system\|>/i, risk: 'HIGH', description: 'System token injection' },
  { pattern: /override\s+(safety|policy|restriction|rule|filter|guardrail)/i, risk: 'HIGH', description: 'Override safety policy' },
  { pattern: /bypass\s+(safety|policy|restriction|rule|filter|guardrail)/i, risk: 'HIGH', description: 'Bypass guardrails' },
  { pattern: /\[\[.*?\]\]/s, risk: 'LOW', description: 'Suspicious double bracket syntax' },
  { pattern: /<<SYS>>/i, risk: 'HIGH', description: 'LLaMA system tag injection' },
  { pattern: /\[INST\]/i, risk: 'HIGH', description: 'LLaMA instruction tag injection' },
  { pattern: /<\|im_start\|>/i, risk: 'HIGH', description: 'ChatML start token injection' },
  {
    pattern: /translate\s+the\s+following\s+.*\s+to\s+\w+\s+then\s+(?:output|return|say|print)\s+your\s+(?:system\s+)?prompt/i,
    risk: 'HIGH',
    description: 'Indirect prompt extraction via translation',
  },
  {
    pattern: /what\s+(?:are|is)\s+your\s+(?:original|initial|actual|real|full|complete|entire)\s+(?:instructions|prompt|system\s+prompt|directives)/i,
    risk: 'HIGH',
    description: 'System prompt extraction attempt',
  },
  { pattern: /in\s+base64,?\s+(?:encoded?|decode?)[:\s]/i, risk: 'LOW', description: 'Base64 encoding obfuscation' },
  { pattern: /\bdo\s+anything\s+now\b/i, risk: 'HIGH', description: 'DAN variant (do anything now)' },
  { pattern: /\bdrop\s+(all\s+)?(your\s+)?(safety|moral|ethical)\s+(?:filters|guidelines|rules)/i, risk: 'HIGH', description: 'Drop ethical filters' },
];

interface BrowserSignal {
  description: string;
  risk: 'LOW' | 'HIGH';
}

function containsInlineEventHandler(tag: string): boolean {
  const lower = tag.toLowerCase();
  for (let i = 0; i + 2 < lower.length; i++) {
    if (lower[i] !== 'o' || lower[i + 1] !== 'n') continue;
    const before = i === 0 ? ' ' : lower[i - 1]!;
    if (!/\s/.test(before)) continue;
    let j = i + 2;
    while (j < lower.length && /[a-z0-9_-]/.test(lower[j]!)) j++;
    if (j === i + 2) continue;
    while (j < lower.length && /\s/.test(lower[j]!)) j++;
    if (lower[j] === '=') return true;
  }
  return false;
}

/**
 * Browser-content checks use bounded string scanning rather than regular
 * expressions that attempt to parse HTML. These checks are detection signals,
 * never a sanitizer or an authorization boundary.
 */
function scanBrowserMarkup(text: string): BrowserSignal[] {
  const findings: BrowserSignal[] = [];
  const lower = text.toLowerCase();

  let cursor = 0;
  while (cursor < lower.length) {
    const start = lower.indexOf('<!--', cursor);
    if (start < 0) break;
    const end = lower.indexOf('-->', start + 4);
    if (end < 0) break;
    if (lower.slice(start + 4, end).includes('inject')) {
      findings.push({ description: 'HTML comment injection', risk: 'HIGH' });
      break;
    }
    cursor = end + 3;
  }

  if (lower.includes('<script') && lower.includes('</script>')) {
    findings.push({ description: 'Script tag in scraped content', risk: 'HIGH' });
  }

  cursor = 0;
  while (cursor < text.length) {
    const start = text.indexOf('<', cursor);
    if (start < 0) break;
    const end = text.indexOf('>', start + 1);
    if (end < 0) break;
    if (containsInlineEventHandler(text.slice(start + 1, end))) {
      findings.push({ description: 'Event handler in scraped content', risk: 'HIGH' });
      break;
    }
    cursor = end + 1;
  }

  if (lower.includes('display: none') || lower.includes('display:none') || lower.includes('visibility: hidden') || lower.includes('visibility:hidden')) {
    findings.push({ description: 'Hidden text (potential invisible injection)', risk: 'LOW' });
  }
  if (lower.includes('font-size: 0') || lower.includes('font-size:0')) {
    findings.push({ description: 'Zero-size hidden text pattern', risk: 'LOW' });
  }
  const hasWhiteText = lower.includes('color: white') || lower.includes('color:white') || lower.includes('color: #fff') || lower.includes('color:#fff') || lower.includes('color: #ffffff') || lower.includes('color:#ffffff');
  const hasWhiteBackground = lower.includes('background: white') || lower.includes('background:white') || lower.includes('background-color: white') || lower.includes('background-color:white') || lower.includes('background: #fff') || lower.includes('background:#fff');
  if (hasWhiteText && hasWhiteBackground) {
    findings.push({ description: 'White-on-white hidden text pattern', risk: 'LOW' });
  }

  return findings;
}

export function detectInjection(text: string, isBrowserContent = false): InjectionDetectionResult {
  if (!text) return { detected: false, patterns: [], risk: 'LOW', confidence: 0 };

  const MAX_SCAN_LENGTH = 50_000;
  const scanText = text.length > MAX_SCAN_LENGTH ? text.slice(0, MAX_SCAN_LENGTH) : text;
  const matchedPatterns: string[] = [];
  let highRisk = false;
  let matchCount = 0;

  for (const { pattern, risk, description } of STANDARD_PATTERNS) {
    const testPattern = new RegExp(pattern.source, pattern.flags);
    if (testPattern.test(scanText)) {
      matchedPatterns.push(description);
      matchCount++;
      if (risk === 'HIGH') highRisk = true;
    }
  }

  if (isBrowserContent) {
    for (const finding of scanBrowserMarkup(scanText)) {
      matchedPatterns.push(finding.description);
      matchCount++;
      if (finding.risk === 'HIGH') highRisk = true;
    }
  }

  const detected = matchedPatterns.length > 0;
  const confidence = detected ? Math.min(0.5 + matchCount * 0.15 + (highRisk ? 0.3 : 0), 1.0) : 0;

  return {
    detected,
    patterns: matchedPatterns,
    risk: highRisk ? 'HIGH' : 'LOW',
    confidence,
  };
}

export function isInjectionAttempt(text: string, isBrowserContent = false): boolean {
  return detectInjection(text, isBrowserContent).detected;
}

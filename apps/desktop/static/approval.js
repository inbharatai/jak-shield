// Approval popup logic. External script so CSP stays script-src 'self'.
const root = document.getElementById('root');
const api = window.jakShield;
let pending = [];

async function render() {
  if (!pending.length) {
    root.className = 'empty';
    root.textContent = 'No pending approvals. You can close this window.';
    return;
  }
  root.className = 'list';
  root.innerHTML = '';
  for (const a of pending) {
    const card = document.createElement('div');
    card.className = 'card';
    const head = document.createElement('div');
    head.innerHTML = `<span class="tool">${escapeHtml(a.toolName)}</span><span class="risk risk-${escapeAttr(a.risk)}">${escapeHtml(a.risk)}</span>`;
    card.appendChild(head);
    const reason = document.createElement('div');
    reason.className = 'reason';
    reason.textContent = a.reason || '(no reason provided)';
    card.appendChild(reason);
    if (a.argsRedacted && Object.keys(a.argsRedacted).length) {
      const args = document.createElement('pre');
      args.className = 'args';
      args.textContent = JSON.stringify(a.argsRedacted, null, 2);
      card.appendChild(args);
    }
    const actions = document.createElement('div');
    actions.className = 'actions';
    const deny = document.createElement('button');
    deny.className = 'deny'; deny.textContent = 'Reject';
    deny.onclick = () => decide(a.id, 'REJECTED', card);
    const allow = document.createElement('button');
    allow.className = 'allow'; allow.textContent = 'Approve';
    allow.onclick = () => decide(a.id, 'APPROVED', card);
    actions.appendChild(deny); actions.appendChild(allow);
    card.appendChild(actions);
    root.appendChild(card);
  }
}

async function decide(id, status, card) {
  card.querySelectorAll('button').forEach(b => b.disabled = true);
  const res = await api.decide(id, status);
  if (res && res.ok) {
    pending = pending.filter(p => p.id !== id);
    render();
  } else {
    const err = document.createElement('div');
    err.className = 'reason'; err.style.color = '#f85149';
    err.textContent = 'Failed: ' + (res?.error || 'unknown error');
    card.appendChild(err);
    card.querySelectorAll('button').forEach(b => b.disabled = false);
  }
}

function escapeHtml(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function escapeAttr(s) { return escapeHtml(s); }

window.jakShield.onApprovalPending((list) => { pending = list; render(); });
(async () => { pending = await api.pendingApprovals(); render(); })();
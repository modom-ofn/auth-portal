document.addEventListener('DOMContentLoaded', async () => {
  const byId = id => document.getElementById(id);
  const status = byId('status-block');
  const start = byId('start-enroll');
  const reset = byId('reset-enroll');
  const pending = byId('pending-panel');
  const qr = byId('qr-container');
  const secret = byId('totp-secret');
  const link = byId('otpauth-link');
  const form = byId('verify-form');
  const input = byId('verify-code');
  const message = byId('verify-message');
  const recovery = byId('recovery-panel');
  const codes = byId('recovery-codes');

  function setLoading(loading) {
    start.disabled = loading;
    reset.disabled = loading;
    form.querySelector('button').disabled = loading;
  }

  function showStatus(data) {
    start.textContent = 'Start enrollment';
    reset.style.display = data.pending ? 'inline-flex' : 'none';
    const parts = [];
    if (data.enabled) {
      start.textContent = 'Rotate secret';
      parts.push('MFA is enabled.');
      if (data.lastUsedAt) parts.push('Last used ' + new Date(data.lastUsedAt).toLocaleString());
      if (typeof data.recoveryCount === 'number') parts.push(data.recoveryCount + ' recovery codes remaining.');
    } else if (data.pending) {
      start.textContent = 'Restart enrollment';
      parts.push('MFA enrollment is pending verification.');
    } else {
      parts.push('MFA is not enabled for this account yet.');
    }
    if (data.enforced) parts.push('MFA is enforced for all users.');
    status.textContent = parts.join(' ');
  }

  async function refreshStatus() {
    try {
      const response = await fetch('/mfa/enroll/status', { credentials: 'same-origin' });
      if (!response.ok) throw new Error('Status unavailable');
      showStatus(await response.json());
    } catch {
      status.textContent = 'Could not load MFA status. Please refresh the page.';
    }
  }

  function clearEnrollment() {
    qr.replaceChildren();
    secret.textContent = '';
    link.removeAttribute('href');
    input.value = '';
  }

  function showQR(png) {
    const fallback = 'QR code unavailable. Enter the secret below manually.';
    if (!png) {
      qr.textContent = fallback;
      return;
    }
    const image = document.createElement('img');
    image.alt = 'Authenticator QR code';
    image.addEventListener('error', () => {
      if (qr.contains(image)) qr.textContent = fallback;
    });
    image.src = 'data:image/png;base64,' + png;
    qr.replaceChildren(image);
  }

  async function startEnrollment() {
    setLoading(true);
    message.textContent = '';
    try {
      const response = await fetch('/mfa/enroll/start', {
        method: 'POST', credentials: 'same-origin', headers: { Accept: 'application/json' },
      });
      if (!response.ok) throw new Error('Enrollment unavailable');
      const data = await response.json();
      clearEnrollment();
      recovery.style.display = 'none';
      codes.replaceChildren();
      secret.textContent = data.secret;
      if (data.otpauth?.startsWith('otpauth://totp/')) link.href = data.otpauth;
      showQR(data.qrCodePng);
      pending.style.display = 'flex';
      const location = new URL(globalThis.location.href);
      location.searchParams.set('pending', '1');
      globalThis.history.replaceState({}, '', location);
      input.focus();
      await refreshStatus();
    } catch {
      status.textContent = 'Could not start enrollment. Refresh the page and try again.';
    } finally {
      setLoading(false);
    }
  }

  function showRecoveryCodes(values) {
    clearEnrollment();
    pending.style.display = 'none';
    codes.replaceChildren();
    for (const value of values) {
      const item = document.createElement('div');
      item.textContent = value;
      codes.appendChild(item);
    }
    recovery.style.display = 'flex';
  }

  async function verify(event) {
    event.preventDefault();
    const code = input.value.trim();
    if (!code) {
      message.textContent = 'Enter your authenticator code.';
      input.focus();
      return;
    }
    setLoading(true);
    message.textContent = '';
    try {
      const response = await fetch('/mfa/enroll/verify', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ code }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok || !data.ok || !Array.isArray(data.recoveryCodes)) {
        message.textContent = data.error || 'Verification failed. Check your code and try again.';
        input.select();
        return;
      }
      showRecoveryCodes(data.recoveryCodes);
      await refreshStatus();
      globalThis.dispatchEvent(new Event('mfa-verified'));
    } catch {
      message.textContent = 'Could not verify the code. Check your connection and try again.';
    } finally {
      setLoading(false);
    }
  }

  start.addEventListener('click', startEnrollment);
  reset.addEventListener('click', startEnrollment);
  form.addEventListener('submit', verify);
  if (new URLSearchParams(globalThis.location.search).has('pending')) pending.style.display = 'flex';
  await refreshStatus();
});

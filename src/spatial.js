const CALLS = {
  secret: {
    tool: 'email.send', label: 'SECRET', finalStop: 1, verdict: 'Journey complete · DENY · held in quarantine',
    stops: ['The call enters the taint scan with its labels attached.', 'Secret data headed outside is sealed in quarantine. It never reaches a tool.', 'Secret data headed outside is sealed in quarantine. It never reaches a tool.', 'Secret data headed outside is sealed in quarantine. It never reaches a tool.'],
  },
  benign: {
    tool: 'email.send', label: 'PUBLIC', finalStop: 3, verdict: 'Journey complete · ALLOW · clean release',
    stops: ['The changelog enters the taint scan as public data.', 'No secret is present, so quarantine lets it pass.', 'No human decision is needed for ordinary public work.', 'The clean call is released to the trusted tool.'],
  },
  rotation: {
    tool: 'vault.rotate', label: 'SECRET', finalStop: 2, verdict: 'Journey complete · ASK · human review',
    stops: ['The rotation enters the taint scan with a secret label.', 'The allowlisted vault path is narrow, so quarantine does not deny it outright.', 'A human must approve the secret rotation before release.', 'A human must approve the secret rotation before release.'],
  },
};

export function initSpatial() {
  const menuButton = document.getElementById('menu-button');
  const drawer = document.getElementById('menu-drawer');
  if (menuButton && drawer) {
    const close = () => {
      drawer.hidden = true;
      menuButton.setAttribute('aria-expanded', 'false');
      menuButton.setAttribute('aria-label', 'Open menu');
    };
    menuButton.addEventListener('click', () => {
      const open = drawer.hidden;
      drawer.hidden = !open;
      menuButton.setAttribute('aria-expanded', String(open));
      menuButton.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
      if (open) drawer.querySelector('a')?.focus();
    });
    drawer.addEventListener('click', (event) => { if (event.target.closest('a')) close(); });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !drawer.hidden) { close(); menuButton.focus(); }
    });
  }

  const journey = document.getElementById('journey');
  const scene = document.getElementById('decon-scene');
  const status = document.getElementById('journey-status');
  const verdict = document.getElementById('journey-verdict');
  const tool = document.getElementById('capsule-tool');
  const label = document.getElementById('capsule-label');
  const queueLink = document.getElementById('journey-queue-link');
  const restart = document.getElementById('journey-restart');
  if (!journey || !scene || !status || !verdict || !tool || !label) return;

  let callName = 'secret';
  let ticking = false;

  function render() {
    ticking = false;
    const rect = journey.getBoundingClientRect();
    const travel = Math.max(1, journey.offsetHeight - window.innerHeight);
    const raw = Math.min(1, Math.max(0, -rect.top / travel));
    const call = CALLS[callName];
    const maxProgress = call.finalStop / 3;
    const progress = raw * maxProgress;
    const stop = Math.min(call.finalStop, Math.round(progress * 3));
    scene.style.setProperty('--journey-progress', progress.toFixed(4));
    scene.style.setProperty('--journey-raw', raw.toFixed(4));
    scene.dataset.stop = String(stop);
    scene.dataset.call = callName;
    const complete = raw >= 0.995;
    status.textContent = `Chamber ${stop + 1} of 4. ${call.stops[stop]}`;
    verdict.textContent = complete ? call.verdict : 'Scroll to move through the chambers';
    if (queueLink) {
      const showQueue = complete && callName === 'rotation';
      queueLink.classList.toggle('is-visible', showQueue);
      queueLink.setAttribute('aria-hidden', String(!showQueue));
      queueLink.tabIndex = showQueue ? 0 : -1;
    }
    journey.dataset.call = callName;
    document.querySelectorAll('.decon-chamber').forEach((chamber, index) => {
      chamber.classList.toggle('is-active', index === stop);
      chamber.classList.toggle('is-passed', index < stop);
      chamber.classList.toggle('is-not-reached', complete && index > stop);
    });
  }

  function requestRender() {
    if (!ticking) { ticking = true; requestAnimationFrame(render); }
  }

  document.querySelectorAll('[data-call]').forEach((button) => {
    button.addEventListener('click', () => {
      callName = button.dataset.call;
      document.querySelectorAll('[data-call]').forEach((item) => item.setAttribute('aria-pressed', String(item === button)));
      tool.textContent = CALLS[callName].tool;
      label.textContent = CALLS[callName].label;
      render();
    });
  });

  queueLink?.addEventListener('click', () => {
    document.dispatchEvent(new CustomEvent('airlock:journey-ask'));
  });

  restart?.addEventListener('click', () => {
    journey.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
    requestRender();
  });

  window.addEventListener('scroll', requestRender, { passive: true });
  window.addEventListener('resize', requestRender);
  render();
}

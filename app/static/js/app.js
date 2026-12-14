/**
 * Ruang Harmoni — Dynamic Client Interactions
 * Pure Vanilla JavaScript — Fast, Lightweight, CSP-Safe
 */

document.addEventListener('DOMContentLoaded', () => {
  // 1. Mobile Navigation Toggle
  const toggle = document.querySelector('[data-nav-toggle]');
  const nav = document.querySelector('[data-nav]');

  if (toggle && nav) {
    toggle.addEventListener('click', () => {
      const isOpen = nav.classList.toggle('open');
      toggle.setAttribute('aria-expanded', String(isOpen));
      toggle.textContent = isOpen ? '✕' : '☰';
    });
  }

  // 2. Active Navigation Link Highlighting
  const currentPath = window.location.pathname;
  const navLinks = document.querySelectorAll('.main-nav a');

  // Hanya satu link yang aktif: pilih href dengan kecocokan terpanjang.
  let best = null;
  let bestLen = -1;
  navLinks.forEach((link) => {
    const href = link.getAttribute('href');
    const matches =
      href === currentPath ||
      (href !== '/' && (currentPath === href || currentPath.startsWith(href + '/')));
    if (matches && href.length > bestLen) {
      best = link;
      bestLen = href.length;
    }
  });
  if (best) best.classList.add('active');

  // 3. Form Confirmation Dialogs
  document.querySelectorAll('form[data-confirm]').forEach((form) => {
    form.addEventListener('submit', (event) => {
      const message = form.getAttribute('data-confirm') || 'Lanjutkan tindakan ini?';
      if (!window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  // 4. Auto-Fade Flash Notices
  const notices = document.querySelectorAll('.notice.success');
  notices.forEach((notice) => {
    setTimeout(() => {
      notice.style.transition = 'opacity 0.6s ease, transform 0.6s ease';
      notice.style.opacity = '0';
      notice.style.transform = 'translateY(-6px)';
      setTimeout(() => {
        notice.remove();
      }, 600);
    }, 5000);
  });

  // 5. Dynamic Instant Table Search (if filter input is present)
  const filterInput = document.querySelector('.filter-bar input[name="q"], input[data-table-filter]');
  const table = document.querySelector('table');

  if (filterInput && table) {
    const rows = table.querySelectorAll('tbody tr');
    filterInput.addEventListener('input', (e) => {
      const query = e.target.value.toLowerCase().trim();
      if (!query) {
        rows.forEach((row) => (row.style.display = ''));
        return;
      }
      rows.forEach((row) => {
        const text = row.textContent.toLowerCase();
        row.style.display = text.includes(query) ? '' : 'none';
      });
    });
  }

  // 6. Smooth Scroll for Page Anchors
  document.querySelectorAll('a[href^="#"]').forEach((anchor) => {
    anchor.addEventListener('click', function (e) {
      const targetId = this.getAttribute('href');
      if (targetId === '#' || targetId === '') return;
      const targetEl = document.querySelector(targetId);
      if (targetEl) {
        e.preventDefault();
        targetEl.scrollIntoView({ behavior: 'smooth' });
      }
    });
  });
});

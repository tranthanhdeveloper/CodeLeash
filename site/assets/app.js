/* CodeLeash Showcase — Lightweight Progressive Enhancement (Zero Dependencies) */
(function () {
  'use strict';

  // Mobile nav toggle
  const navToggle = document.getElementById('nav-toggle');
  const navLinks = document.getElementById('nav-links');
  if (navToggle && navLinks) {
    navToggle.addEventListener('click', () => {
      const open = navLinks.classList.toggle('is-open');
      navToggle.setAttribute('aria-expanded', String(open));
    });
    navLinks.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', () => {
        navLinks.classList.remove('is-open');
        navToggle.setAttribute('aria-expanded', 'false');
      });
    });
  }

  // Generic accessible tablists (Hero Gate Console + Client Config Tabs)
  document.querySelectorAll('[data-tablist]').forEach((tablist) => {
    const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
    tabs.forEach((tab) => {
      tab.addEventListener('click', () => {
        const targetId = tab.getAttribute('aria-controls');
        tabs.forEach((t) => {
          const active = t === tab;
          t.setAttribute('aria-selected', String(active));
          const panelId = t.getAttribute('aria-controls');
          const panel = panelId ? document.getElementById(panelId) : null;
          if (panel) panel.hidden = !active;
        });
        const activePanel = targetId ? document.getElementById(targetId) : null;
        if (activePanel) activePanel.hidden = false;
      });
    });
  });

  // Tool Catalog Filter & Instant Search
  const filterButtons = Array.from(document.querySelectorAll('[data-filter]'));
  const searchInput = document.getElementById('tool-search');
  const toolGroups = Array.from(document.querySelectorAll('[data-tool-group]'));
  const emptyState = document.getElementById('tool-empty');
  let activeFilter = 'all';

  function applyToolFilters() {
    const query = (searchInput ? searchInput.value : '').trim().toLowerCase();
    let visibleCount = 0;

    toolGroups.forEach((group) => {
      const cat = group.getAttribute('data-category') || '';
      const text = (group.textContent || '').toLowerCase();
      const matchesCat = activeFilter === 'all' || cat === activeFilter;
      const matchesQuery = !query || text.includes(query);
      const show = matchesCat && matchesQuery;
      group.hidden = !show;
      if (show) visibleCount += 1;
    });

    if (emptyState) {
      emptyState.hidden = visibleCount > 0;
    }
  }

  filterButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      activeFilter = btn.getAttribute('data-filter') || 'all';
      filterButtons.forEach((b) => {
        b.setAttribute('aria-pressed', String(b === btn));
      });
      applyToolFilters();
    });
  });

  if (searchInput) {
    searchInput.addEventListener('input', applyToolFilters);
  }

  // Copy-to-Clipboard buttons
  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetId = btn.getAttribute('data-copy-target');
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target) return;
      const text = target.textContent || '';
      try {
        await navigator.clipboard.writeText(text.trim());
        const prev = btn.textContent;
        btn.textContent = 'Copied ✓';
        setTimeout(() => {
          btn.textContent = prev;
        }, 1600);
      } catch (_err) {
        btn.textContent = 'Select & Copy';
        setTimeout(() => {
          btn.textContent = 'Copy';
        }, 1600);
      }
    });
  });
})();

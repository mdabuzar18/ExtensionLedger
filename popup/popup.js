/**
 * ExtensionLedger - Browser Toolbar Popup Controller
 * Connects directly to local storage and browser management API.
 * Never fabricates protection claims or mock states.
 */

import { getInventory } from '../src/core/inventory.js';
import { getBaseline, getReviewedChanges, saveBaseline, getAllowlist } from '../src/core/storage.js';
import { diffSnapshots } from '../src/core/differ.js';
import { evaluateAllChanges, SEVERITY_LEVELS } from '../src/core/riskEngine.js';
import { isExtensionEnvironment, setExtensionEnabled } from '../src/core/browserApi.js';

document.addEventListener('DOMContentLoaded', () => {
  const elements = {
    btnScanRefresh: document.getElementById('btnScanRefresh'),
    spinIcon: document.querySelector('.spin-icon'),
    statusStrip: document.getElementById('statusStrip'),
    statusStripPrimary: document.getElementById('statusStripPrimary'),
    statusStripSecondary: document.getElementById('statusStripSecondary'),
    statusBadgePill: document.getElementById('statusBadgePill'),

    // View States
    stateLoading: document.getElementById('stateLoading'),
    statePermissionDenied: document.getElementById('statePermissionDenied'),
    stateError: document.getElementById('stateError'),
    stateErrorMsg: document.getElementById('stateErrorMsg'),
    stateContent: document.getElementById('stateContent'),
    stateEmptyChanges: document.getElementById('stateEmptyChanges'),

    // Dynamic Lists & Controls
    pendingCountBadge: document.getElementById('pendingCountBadge'),
    popupSectionTitle: document.getElementById('popupSectionTitle'),
    priorityChangeList: document.getElementById('priorityChangeList'),
    popupInventoryCount: document.getElementById('popupInventoryCount'),
    popupBaselineDate: document.getElementById('popupBaselineDate'),
    popupSearchInput: document.getElementById('popupSearchInput'),
    popupViewTabs: document.getElementById('popupViewTabs'),
    popupToast: document.getElementById('popupToast'),

    // Buttons
    btnOpenFullDashboard: document.getElementById('btnOpenFullDashboard'),
    btnRetryScan: document.getElementById('btnRetryScan'),
    btnGrantPermission: document.getElementById('btnGrantPermission')
  };

  const popupState = {
    inventory: [],
    pendingChanges: [],
    viewMode: 'pending',
    search: ''
  };

  function showPopupToast(msg, isError = false) {
    if (!elements.popupToast) return;
    elements.popupToast.textContent = msg;
    elements.popupToast.className = `popup-toast${isError ? ' error' : ''}`;
    elements.popupToast.style.display = 'block';
    setTimeout(() => {
      if (elements.popupToast) elements.popupToast.style.display = 'none';
    }, 3200);
  }

  // Switch between visual UI states
  function showViewState(viewName) {
    elements.stateLoading.style.display = viewName === 'loading' ? 'block' : 'none';
    elements.statePermissionDenied.style.display = viewName === 'permission_denied' ? 'block' : 'none';
    elements.stateError.style.display = viewName === 'error' ? 'block' : 'none';
    elements.stateContent.style.display = viewName === 'content' ? 'block' : 'none';
  }

  /**
   * Main audit execution for popup
   */
  async function runAudit() {
    elements.spinIcon?.classList.add('spinning');
    showViewState('loading');

    try {
      // 1. Check management API availability in extension environment
      if (typeof chrome !== 'undefined' && chrome.runtime && !chrome.management) {
        showViewState('permission_denied');
        elements.spinIcon?.classList.remove('spinning');
        return;
      }

      // 2. Fetch real local inventory
      const inventory = await getInventory();
      popupState.inventory = inventory;
      elements.popupInventoryCount.textContent = `${inventory.length} Extension${inventory.length !== 1 ? 's' : ''} Monitored`;

      // 3. Fetch active baseline
      const baseline = await getBaseline();

      if (!baseline) {
        // Truthful initial state: baseline not yet captured by user
        popupState.pendingChanges = [];
        setStripStatus('no_baseline', 'Baseline Not Created', 'Click Capture Baseline in dashboard to begin', 'Setup');
        elements.popupBaselineDate.textContent = 'Baseline: Not created';
        elements.pendingCountBadge.textContent = '0 Pending';
        renderActivePopupView();
        showViewState('content');
        elements.spinIcon?.classList.remove('spinning');
        return;
      }

      const baselineDate = new Date(baseline.timestamp).toLocaleDateString(undefined, {
        month: 'short', day: 'numeric'
      });
      elements.popupBaselineDate.textContent = `Baseline: ${baseline.label || baselineDate}`;

      // 4. Compare current inventory with baseline
      const rawDiff = diffSnapshots(baseline, inventory);
      const allowlist = await getAllowlist();
      const changes = evaluateAllChanges(rawDiff, allowlist);
      const reviewedMap = await getReviewedChanges();

      // Filter unreviewed actionable changes
      const pendingChanges = changes.filter(c => 
        c.assessment.requiresReview && !reviewedMap[c.changeKey]
      );

      // Sort priority changes (Critical > High > Medium > Low)
      const rank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
      pendingChanges.sort((a, b) => (rank[b.assessment.severity] || 0) - (rank[a.assessment.severity] || 0));

      popupState.pendingChanges = pendingChanges;
      elements.pendingCountBadge.textContent = `${pendingChanges.length} Pending`;

      // 5. Update Status Strip
      if (pendingChanges.length > 0) {
        const hasCritical = pendingChanges.some(c => c.assessment.severity === SEVERITY_LEVELS.CRITICAL);
        const hasHigh = pendingChanges.some(c => c.assessment.severity === SEVERITY_LEVELS.HIGH);

        if (hasCritical) {
          setStripStatus(
            'critical',
            'Critical Permission Drift',
            `${pendingChanges.length} change(s) require security review`,
            'Critical'
          );
        } else if (hasHigh) {
          setStripStatus(
            'high',
            'Elevated Capabilities Added',
            `${pendingChanges.length} change(s) require review`,
            'Review'
          );
        } else {
          setStripStatus(
            'pending',
            'Extension Changes Observed',
            `${pendingChanges.length} unreviewed update(s) detected`,
            'Review'
          );
        }
      } else {
        setStripStatus(
          'synced',
          'Baseline Synchronized',
          `${inventory.length} extension(s) match approved baseline`,
          'Synced'
        );
      }

      renderActivePopupView();
      showViewState('content');
    } catch (err) {
      console.error('[ExtensionLedger Popup Error]:', err);
      elements.stateErrorMsg.textContent = err.message || 'Error communicating with local storage.';
      showViewState('error');
    } finally {
      elements.spinIcon?.classList.remove('spinning');
    }
  }

  function setStripStatus(variant, primary, secondary, pillText) {
    elements.statusStrip.className = 'status-strip';
    if (variant === 'critical') {
      elements.statusStrip.classList.add('status-alert-critical');
    } else if (variant === 'high' || variant === 'pending') {
      elements.statusStrip.classList.add('status-alert-pending');
    } else {
      elements.statusStrip.classList.add('status-synced');
    }

    elements.statusStripPrimary.textContent = primary;
    elements.statusStripSecondary.textContent = secondary;
    elements.statusBadgePill.textContent = pillText;
  }

  function renderActivePopupView() {
    const q = popupState.search.trim().toLowerCase();

    if (popupState.viewMode === 'all') {
      if (elements.popupSectionTitle) elements.popupSectionTitle.textContent = 'Monitored Extensions';
      const filtered = popupState.inventory.filter(ext =>
        !q || ext.name.toLowerCase().includes(q) || ext.id.toLowerCase().includes(q)
      );
      if (filtered.length === 0) {
        elements.priorityChangeList.innerHTML = '';
        elements.stateEmptyChanges.style.display = 'block';
      } else {
        elements.stateEmptyChanges.style.display = 'none';
        renderAllExtensions(filtered.slice(0, 12));
      }
      return;
    }

    if (elements.popupSectionTitle) elements.popupSectionTitle.textContent = 'Change Intelligence';
    const filteredChanges = popupState.pendingChanges.filter(c =>
      !q || c.extensionName.toLowerCase().includes(q) || (c.assessment.title || '').toLowerCase().includes(q)
    );
    if (filteredChanges.length === 0) {
      elements.priorityChangeList.innerHTML = '';
      elements.stateEmptyChanges.style.display = 'block';
    } else {
      elements.stateEmptyChanges.style.display = 'none';
      renderPriorityChanges(filteredChanges.slice(0, 6));
    }
  }

  function attachImageFallbacks(container, fallbackSrc) {
    container?.querySelectorAll('img').forEach(img => {
      img.addEventListener('error', () => {
        if (!img.dataset.fallbackApplied) {
          img.dataset.fallbackApplied = 'true';
          img.src = fallbackSrc;
        }
      });
    });
  }

  function renderAllExtensions(extensions) {
    const defaultIcon = '../icons/icon-16.png';
    elements.priorityChangeList.innerHTML = extensions.map(ext => `
      <div class="stream-card border-${ext.hasBroadHost ? 'medium' : 'info'}" data-ext="${escapeAttr(ext.id)}">
        <div class="stream-card-top">
          <div class="stream-ext-identity">
            <img class="stream-ext-icon" src="${ext.iconUrl || defaultIcon}" alt="">
            <span class="stream-ext-name">${escapeHtml(ext.name)}</span>
          </div>
          <span class="badge-tag ${ext.enabled ? 'info' : 'medium'}">${ext.enabled ? 'Active' : 'Disabled'}</span>
        </div>
        <div class="stream-card-summary">${escapeHtml(ext.websiteScope || 'No host access')} &bull; ${ext.apiPermissions.length} APIs</div>
        <div class="stream-card-footer">
          <span>v${escapeHtml(ext.version || '1.0')}</span>
          <div style="display: flex; gap: 6px; align-items: center;">
            <button class="btn-compact btn-ghost btn-quick-toggle" data-ext="${escapeAttr(ext.id)}" data-enabled="${ext.enabled}" style="font-size: 0.65rem; padding: 2px 6px;">${ext.enabled ? 'Disable' : 'Enable'}</button>
            <span class="action-link-arrow">Inspect &rarr;</span>
          </div>
        </div>
      </div>
    `).join('');
    attachImageFallbacks(elements.priorityChangeList, defaultIcon);

    elements.priorityChangeList.querySelectorAll('.stream-card').forEach(card => {
      card.addEventListener('click', () => {
        openDashboard(`#ext=${encodeURIComponent(card.dataset.ext)}`);
      });
      const btn = card.querySelector('.btn-quick-toggle');
      btn?.addEventListener('click', async (e) => {
        e.stopPropagation();
        const extId = btn.dataset.ext;
        const currentlyEnabled = btn.dataset.enabled === 'true';
        btn.disabled = true;
        btn.textContent = '...';
        const res = await setExtensionEnabled(extId, !currentlyEnabled);
        if (!res.success) {
          showPopupToast(res.message || 'Could not update extension state.', true);
          btn.disabled = false;
          btn.textContent = currentlyEnabled ? 'Disable' : 'Enable';
        } else {
          showPopupToast(`Extension ${currentlyEnabled ? 'disabled' : 'enabled'}.`);
          await runAudit();
        }
      });
    });
  }

  /**
   * Renders the top priority change cards
   */
  function renderPriorityChanges(items) {
    const defaultIcon = '../icons/icon-16.png';
    let html = '';

    for (const item of items) {
      const sev = item.assessment.severity.toLowerCase();
      const icon = item.iconUrl || defaultIcon;

      html += `
        <div class="stream-card border-${sev}" data-finding="${escapeAttr(item.changeKey)}" data-ext="${escapeAttr(item.extensionId)}">
          <div class="stream-card-top">
            <div class="stream-ext-identity">
              <img class="stream-ext-icon" src="${icon}" alt="">
              <span class="stream-ext-name">${escapeHtml(item.extensionName)}</span>
            </div>
            <span class="badge-tag ${sev}">${item.assessment.severity}</span>
          </div>
          <div class="stream-card-title">${escapeHtml(item.assessment.title)}</div>
          <div class="stream-card-summary">${escapeHtml(item.assessment.whatChanged || item.summary)}</div>
          <div class="stream-card-footer">
            <span>v${escapeHtml(item.extensionVersion || '1.0')}</span>
            <div style="display: flex; gap: 6px; align-items: center;">
              <button class="btn-compact btn-ghost btn-quick-disable" data-ext="${escapeAttr(item.extensionId)}" style="font-size: 0.65rem; padding: 2px 6px;">Disable</button>
              <span class="action-link-arrow">Investigate &rarr;</span>
            </div>
          </div>
        </div>
      `;
    }

    elements.priorityChangeList.innerHTML = html;
    attachImageFallbacks(elements.priorityChangeList, defaultIcon);

    // Attach click listeners to deep-link into dashboard and handle quick disable
    elements.priorityChangeList.querySelectorAll('.stream-card').forEach(card => {
      card.addEventListener('click', () => {
        const findingKey = card.dataset.finding;
        const extId = card.dataset.ext;
        openDashboard(`#finding=${encodeURIComponent(findingKey)}&ext=${encodeURIComponent(extId)}`);
      });

      const btnDisable = card.querySelector('.btn-quick-disable');
      if (btnDisable) {
        btnDisable.addEventListener('click', async (e) => {
          e.stopPropagation();
          const extId = btnDisable.dataset.ext;
          btnDisable.disabled = true;
          btnDisable.textContent = '...';
          try {
            const res = await setExtensionEnabled(extId, false);
            if (!res.success) {
              showPopupToast(res.message || 'Could not disable extension.', true);
              btnDisable.disabled = false;
              btnDisable.textContent = 'Disable';
            } else {
              showPopupToast('Extension disabled.');
              await runAudit();
            }
          } catch (err) {
            showPopupToast(`Could not disable: ${err.message}`, true);
            btnDisable.disabled = false;
            btnDisable.textContent = 'Disable';
          }
        });
      }
    });
  }

  function openDashboard(hash = '') {
    if (!hash && typeof chrome !== 'undefined' && typeof chrome.runtime?.openOptionsPage === 'function') {
      chrome.runtime.openOptionsPage();
      return;
    }
    const targetUrl = chrome.runtime?.getURL 
      ? chrome.runtime.getURL(`dashboard/dashboard.html${hash}`) 
      : `../dashboard/dashboard.html${hash}`;

    if (typeof chrome !== 'undefined' && chrome.tabs?.create) {
      chrome.tabs.create({ url: targetUrl });
    } else {
      window.open(targetUrl, '_blank');
    }
  }

  // Event Listeners
  elements.btnScanRefresh.addEventListener('click', () => runAudit());
  elements.btnRetryScan.addEventListener('click', () => runAudit());
  elements.btnOpenFullDashboard.addEventListener('click', () => openDashboard());
  elements.popupSearchInput?.addEventListener('input', (e) => {
    popupState.search = e.target.value;
    renderActivePopupView();
  });
  elements.popupViewTabs?.querySelectorAll('.popup-view-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      popupState.viewMode = tab.dataset.view;
      elements.popupViewTabs.querySelectorAll('.popup-view-tab').forEach(t => t.classList.toggle('active', t === tab));
      renderActivePopupView();
    });
  });
  elements.btnGrantPermission.addEventListener('click', () => {
    if (typeof chrome !== 'undefined' && chrome.runtime?.openOptionsPage) {
      chrome.runtime.openOptionsPage();
    } else {
      openDashboard();
    }
  });

  // Safe string helpers
  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  function escapeAttr(str) {
    if (!str) return '';
    return String(str).replace(/"/g, '&quot;');
  }

  // Initial Execution
  runAudit();
});

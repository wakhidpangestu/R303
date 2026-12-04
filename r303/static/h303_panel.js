/* Hackathon 303 Readiness & Cluster Scoreboard UI Panel (Carbon / Zero-AI-Slop) */
(function () {
  'use strict';

  function escHtml(v) {
    return String(v == null ? '' : v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatBytes(bytes) {
    var n = Number(bytes || 0);
    if (n <= 0) return '-';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function renderBinaries(goBins, optTools) {
    var container = document.getElementById('h303-bin-badges');
    if (!container) return;
    var allItems = (Array.isArray(goBins) ? goBins : []).concat(
      Array.isArray(optTools) ? optTools : []
    );
    if (allItems.length === 0) {
      container.innerHTML = '<span class="badge b-slate">No binary status reported</span>';
      return;
    }
    container.innerHTML = allItems.map(function (b) {
      var cls = b.installed ? 'b-emerald' : 'b-slate';
      var tag = b.installed ? 'OK' : 'MISSING';
      return '<span class="badge ' + cls + '">' + escHtml(b.name) + ' : ' + tag + '</span>';
    }).join('');
  }

  function renderOverview(ov) {
    var navCnt = document.getElementById('nav-h303-cnt');
    if (navCnt) {
      navCnt.textContent = (ov.submissions_count || 0) + ' subs';
    }

    var netraEl = document.getElementById('h303-kpi-netra');
    if (netraEl) {
      netraEl.innerHTML = ov.netra_configured
        ? '<span class="badge b-emerald">CONFIGURED</span>'
        : '<span class="badge b-amber">UNSET (.env)</span>';
    }

    var binsEl = document.getElementById('h303-kpi-bins');
    if (binsEl) {
      var ready = Number(ov.go_binaries_ready || 0);
      var total = Number(ov.go_binaries_total || 12);
      var cls = ready >= 7 ? 'b-emerald' : (ready >= 1 ? 'b-amber' : 'b-slate');
      binsEl.innerHTML = '<span class="badge ' + cls + '">' + ready + '/' + total + ' READY</span>';
    }

    var clEl = document.getElementById('h303-kpi-clusters');
    if (clEl) {
      var csum = ov.cluster_summary || {};
      var multi = Number(csum.multi_class_valid_clusters || 0);
      var elig = Number(csum.submission_eligible_clusters || 0);
      clEl.textContent = multi + ' multi-class (' + elig + ' eligible)';
    }

    var subsEl = document.getElementById('h303-kpi-subs');
    if (subsEl) {
      subsEl.textContent = (ov.submissions_valid_count || 0) + '/' + (ov.submissions_count || 0) + ' valid';
    }

    var scoreEl = document.getElementById('h303-kpi-score');
    if (scoreEl) {
      var top4 = Number(ov.projected_top4_score || 0);
      var scaled = Number(ov.projected_scaled_score || 0);
      scoreEl.textContent = scaled + ' pts (Top4: ' + top4 + '/80)';
    }

    var funnelEl = document.getElementById('h303-funnel-summary');
    if (funnelEl) {
      var va = ov.vault_audit || {};
      var vv = ov.verified_vault || {};
      var ap = ov.autopilot || {};
      var lockedCats = va.distinct_valid_roots_locked || {};
      if (!ov.has_data) {
        funnelEl.innerHTML =
          '<div class="sec-sub">Belum ada artefak Hackathon 303 di folder data/. Jalankan ' +
          '<code class="mono">python -m r303 h303 audit-vault --out data/h303_root_clusters.json</code> ' +
          'atau <code class="mono">python -m r303 h303 autopilot</code>.</div>';
      } else {
        var oq = ov.outbox_queue || {};
        funnelEl.innerHTML =
          '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">' +
          '<span class="badge b-ice">Autopilot: ' + escHtml(ap.status || ov.status || 'ready') + '</span>' +
          '<span class="badge b-emerald">Root JUDOL: ' + Number(lockedCats.JUDOL || 0) + '</span>' +
          '<span class="badge b-slate">PHISHING_ID: ' + Number(lockedCats.PHISHING_ID || 0) + '</span>' +
          '<span class="badge b-slate">PINJOL: ' + Number(lockedCats.PINJOL_ILEGAL || 0) + '</span>' +
          '<span class="badge b-amber">Live 200 Probed: ' + Number(vv.live_200_count || 0) + '/' + Number(vv.total_probed || 0) + '</span>' +
          '<span class="badge b-ice">Orca Outbox: ' +
          Number(oq.pending || 0) + ' pending / ' +
          Number(oq.updates || 0) + ' upd / ' +
          Number(oq.submitted || 0) + ' sent / ' +
          Number(oq.failed || 0) + ' failed</span>' +
          '</div>';
      }
    }

    renderBinaries(ov.go_binaries || [], ov.optional_tools || []);
  }

  function renderClusters(data) {
    var tbody = document.getElementById('h303-clusters-tbody');
    var srcEl = document.getElementById('h303-clusters-source');
    if (!tbody) return;
    if (srcEl) {
      srcEl.textContent = data.source ? ('Source: ' + data.source) : 'No cluster manifest yet';
    }
    var clusters = data.clusters || [];
    if (!clusters.length) {
      tbody.innerHTML =
        '<tr><td colspan="7" class="sec-sub" style="text-align:center;padding:18px;">' +
        'Belum ada manifest klaster. Jalankan <code class="mono">r303 h303 audit-vault --out data/h303_root_clusters.json</code>.' +
        '</td></tr>';
      return;
    }
    tbody.innerHTML = clusters.slice(0, 30).map(function (c) {
      var multiBadge = c.cluster_valid_multi_class
        ? '<span class="badge b-emerald">MULTI-CLASS</span>'
        : '<span class="badge b-amber">SINGLE/WEAK</span>';
      var tierCls = String(c.slot_tier || '').indexOf('FULL') !== -1 || Number(c.rank) <= 4 ? 'b-emerald' : 'b-slate';
      var sigs = (c.strong_signal_classes || []).join(', ') || '-';
      return (
        '<tr>' +
        '<td class="mono num">#' + escHtml(c.rank) + '</td>' +
        '<td class="mono">' + escHtml(c.cluster_id) + '</td>' +
        '<td class="mono" style="color:var(--ice);">' + escHtml(c.seed_domain || '(ineligible)') + '</td>' +
        '<td class="mono num">' + escHtml(c.domain_count) + '</td>' +
        '<td>' + multiBadge + ' <span class="sec-sub mono">' + escHtml(sigs) + '</span></td>' +
        '<td class="mono num"><strong>' + escHtml(c.projected_score) + '</strong>/20</td>' +
        '<td><span class="badge ' + tierCls + '">' + escHtml(c.slot_tier) + '</span></td>' +
        '</tr>'
      );
    }).join('');
  }

  function renderSubmissions(data) {
    var tbody = document.getElementById('h303-subs-tbody');
    if (!tbody) return;
    var subs = data.submissions || [];
    if (!subs.length) {
      tbody.innerHTML =
        '<tr><td colspan="7" class="sec-sub" style="text-align:center;padding:18px;">' +
        'Belum ada paket submission di <code class="mono">data/h303_submissions/</code>.' +
        '</td></tr>';
      return;
    }
    tbody.innerHTML = subs.map(function (s) {
      var valBadge = s.lampiran_c_valid
        ? '<span class="badge b-emerald">LAMPIRAN C VALID</span>'
        : '<span class="badge b-crimson">NEEDS FIX (' + (s.validation_errors || []).length + ')</span>';
      var ticketBadge = s.ticket_count > 0
        ? '<span class="badge b-ice">' + escHtml(s.ticket_count) + ' ref_id</span>'
        : '<span class="badge b-slate">0 tickets</span>';
      return (
        '<tr>' +
        '<td class="mono">' + escHtml(s.submission_id) + '</td>' +
        '<td class="mono" style="color:var(--ice);">' + escHtml(s.seed_domain || s.bundle_dir) + '</td>' +
        '<td>' + valBadge + '</td>' +
        '<td class="mono num"><strong>' + escHtml(s.capped_score) + '</strong>/20 <span class="sec-sub">(raw ' + escHtml(s.raw_score) + ')</span></td>' +
        '<td>' + ticketBadge + ' <span class="sec-sub mono">upd ' + escHtml(s.free_updates_used) + '/' + escHtml(s.max_free_updates) + '</span></td>' +
        '<td class="mono num">' + escHtml(formatBytes(s.pdf_size_bytes)) + '</td>' +
        '<td class="mono sec-sub">' + escHtml(s.highest_act_item || '-') + '</td>' +
        '</tr>'
      );
    }).join('');
  }

  async function loadH303Panel() {
    try {
      var resAll = await Promise.all([
        fetch('/api/h303/overview'),
        fetch('/api/h303/clusters?limit=30'),
        fetch('/api/h303/submissions')
      ]);
      if (resAll[0].ok) renderOverview(await resAll[0].json());
      if (resAll[1].ok) renderClusters(await resAll[1].json());
      if (resAll[2].ok) renderSubmissions(await resAll[2].json());
    } catch (err) {
      if (typeof window.showToast === 'function') {
        window.showToast('H303 LOAD ERROR', String(err), 'err');
      }
    }
  }

  window.loadH303Panel = loadH303Panel;
})();

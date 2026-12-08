(function () {
  const STORAGE_KEY = 'dhrubotara_pki_lab_cfg_v1';

  const DISTROS = {
    peppermint: {
      label: 'Peppermint OS (Debian-based, Lightweight Xfce)',
      minRam: 1024,
      recRam: 1536,
      minDisk: 10,
      browser: 'firefox-esr',
      note: 'Great for 1-2 GB VMs. Uses apt + systemd; verify curl & Firefox/LibreWolf.'
    },
    debian_netinst: {
      label: 'Debian 12 / 13 (Xfce / LXQt / Netinst)',
      minRam: 768,
      recRam: 1024,
      minDisk: 10,
      browser: 'firefox-esr',
      note: 'Lightest footprint for Server VM (~512-1024 MB RAM).'
    },
    lubuntu: {
      label: 'Lubuntu 24.04 / 22.04 (Ubuntu LXQt, Lightweight)',
      minRam: 1024,
      recRam: 1536,
      minDisk: 10,
      browser: 'firefox',
      note: 'Lightweight Ubuntu derivative; ships LXQt desktop.'
    },
    xubuntu: {
      label: 'Xubuntu 24.04 / 22.04 (Ubuntu Xfce, Lightweight)',
      minRam: 1024,
      recRam: 2048,
      minDisk: 12,
      browser: 'firefox',
      note: 'Balanced lightweight desktop; smooth Wireshark + browser.'
    },
    mint_xfce: {
      label: 'Linux Mint 21 / 22 XFCE (Ubuntu-based)',
      minRam: 1536,
      recRam: 2048,
      minDisk: 15,
      browser: 'firefox',
      note: 'Clean GUI; disable snap blocks not needed for native Firefox.'
    },
    q4os: {
      label: 'Q4OS / Bodhi Linux (Ultra-Light Debian/Ubuntu)',
      minRam: 768,
      recRam: 1024,
      minDisk: 10,
      browser: 'firefox-esr',
      note: 'Ideal when host PC has <= 8 GB total RAM.'
    },
    mx_systemd: {
      label: 'MX Linux (Debian-based — Boot with systemd)',
      minRam: 1024,
      recRam: 1536,
      minDisk: 12,
      browser: 'firefox-esr',
      note: 'Select "systemd" in MX GRUB Advanced Options so systemctl works.'
    },
    ubuntu24: {
      label: 'Ubuntu 26.04 / 24.04 / 22.04 LTS (Server or Desktop)',
      minRam: 2048,
      recRam: 2048,
      minDisk: 15,
      browser: 'firefox',
      note: 'Standard Ubuntu LTS; use Ubuntu Server CLI for low-RAM Server VM.'
    },
    kali: {
      label: 'Kali Linux (Debian-based)',
      minRam: 2048,
      recRam: 2048,
      minDisk: 20,
      browser: 'firefox-esr',
      note: 'Pre-installed security tools + Wireshark.'
    }
  };

  const DEFAULTS = {
    domain: 'dhrubotara.test',
    serverIp: '192.168.56.3',
    clientIp: '192.168.56.4',
    serverUser: 'pulok',
    clientUser: 'pulok',
    sshPort: '3000',
    vmRamMb: '1536',
    vmDiskGb: '15',
    vmOs: 'peppermint',
    subcaPass: 'cybersec123',
    stepPass: 'cybersec123',
    portalUser: 'admin',
    portalPass: 'admin123',
    pgpName: 'Dhrubotara Diagnostics CA',
    pgpEmail: 'admin@dhrubotara.test',
    clientPgpName: 'Dhrubotara Branch Client',
    clientPgpEmail: 'client@dhrubotara.test',
    tlsMode: 'both',
    acmeMinutes: '5',
    banThreshold: '20',
    nmConn: 'Wired connection 2',
    setupSsh: 'yes',
    customDomain: 'exam.test',
    customAlg: 'RSA2048',
    customTier: 'DV',
    customEku: 'server_cert',
    customHeading: 'Faculty Exam Custom Domain Verified!',
    customBody: 'Served over HTTPS with Two-Tier OpenSSL PKI and HSTS.',
    certCountry: 'BD',
    certState: 'Dhaka',
    certOrg: 'Dhrubotara Diagnostics'
  };

  function getConfig() {
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
      return Object.assign({}, DEFAULTS, saved);
    } catch (_) {
      return Object.assign({}, DEFAULTS);
    }
  }

  function saveConfig(patch) {
    const merged = Object.assign({}, getConfig(), patch);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(merged));
    } catch (_) {}
    return merged;
  }

  function resetConfig() {
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch (_) {}
    return Object.assign({}, DEFAULTS);
  }

  function populateDistroSelect(selectEl) {
    if (!selectEl) return;
    selectEl.innerHTML = Object.keys(DISTROS)
      .map((id) => `<option value="${escHtml(id)}">${escHtml(DISTROS[id].label)}</option>`)
      .join('');
  }

  function hydrateForm(formEl) {
    const cfg = getConfig();
    if (!formEl) return cfg;
    populateDistroSelect(formEl.querySelector('select[name="vmOs"]'));
    Array.from(formEl.elements).forEach((el) => {
      if (el.name && cfg[el.name] !== undefined) {
        if (el.name === 'vmOs' && !DISTROS[cfg.vmOs]) {
          el.value = 'peppermint';
        } else {
          el.value = cfg[el.name];
        }
      }
    });
    return cfg;
  }

  function readForm(formEl) {
    const data = {};
    Array.from(formEl.elements).forEach((el) => {
      if (!el.name) return;
      data[el.name] = el.value.trim();
    });
    return saveConfig(data);
  }

  async function copyText(text, btn) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      if (btn) {
        const prev = btn.textContent;
        btn.textContent = 'Copied ✓';
        btn.classList.add('copied');
        setTimeout(() => {
          btn.textContent = prev;
          btn.classList.remove('copied');
        }, 1400);
      }
    } catch (_) {
      if (btn) btn.textContent = 'Copy Failed';
    }
  }

  function escHtml(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function renderGroups(container, groups, filterMode) {
    if (!container) return;
    const filtered = groups
      .map((g) => {
        const items = (g.items || []).filter(
          (item) => !filterMode || filterMode === 'all' || item.mode === filterMode || g.mode === filterMode
        );
        return Object.assign({}, g, { items });
      })
      .filter((g) => g.items.length > 0);

    if (!filtered.length) {
      container.innerHTML = '<div class="card">No commands match this filter.</div>';
      return;
    }

    let html = '';
    let globalIdx = 1;
    filtered.forEach((g, gi) => {
      const groupAllCmds = g.items.map((it) => it.cmd).join('\n\n');
      html += `
        <div class="cmd-group">
          <div class="cmd-group-head">
            <div>
              <span class="cmd-group-title">${escHtml(g.title)}</span>
              ${g.subtitle ? `<span class="cmd-group-sub">${escHtml(g.subtitle)}</span>` : ''}
            </div>
            <button type="button" class="copy-btn group-copy-btn" data-gi="${gi}">Copy Section (${g.items.length})</button>
          </div>
          <div class="cmd-list">
            ${g.items
              .map((it, ii) => {
                const n = String(globalIdx++).padStart(2, '0');
                return `
                  <div class="cmd-item">
                    <div class="cmd-top">
                      <div class="cmd-meta">
                        <span class="cmd-num">#${n}</span>
                        <span class="cmd-label">${escHtml(it.label)}</span>
                        ${it.note ? `<span class="cmd-note">— ${escHtml(it.note)}</span>` : ''}
                      </div>
                      <button type="button" class="copy-btn item-copy-btn" data-gi="${gi}" data-ii="${ii}">Copy</button>
                    </div>
                    <pre class="cmd-code">${escHtml(it.cmd)}</pre>
                  </div>`;
              })
              .join('')}
          </div>
        </div>`;
    });

    container.innerHTML = html;

    container.querySelectorAll('.item-copy-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const g = filtered[Number(btn.dataset.gi)];
        const it = g && g.items[Number(btn.dataset.ii)];
        if (it) copyText(it.cmd, btn);
      });
    });

    container.querySelectorAll('.group-copy-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const g = filtered[Number(btn.dataset.gi)];
        if (g) copyText(g.items.map((i) => `# ${i.label}\n${i.cmd}`).join('\n\n'), btn);
      });
    });
  }

  function ipv4ReverseParts(ip) {
    const p = (ip || '192.168.56.3').split('.');
    return {
      o1: p[0] || '192',
      o2: p[1] || '168',
      o3: p[2] || '56',
      o4: p[3] || '3',
      revZone: `${p[2] || '56'}.${p[1] || '168'}.${p[0] || '192'}`
    };
  }

  function checkSysReqs(cfg) {
    const distro = DISTROS[cfg.vmOs] || DISTROS.peppermint;
    const ram = Number(cfg.vmRamMb || distro.recRam);
    const disk = Number(cfg.vmDiskGb || distro.minDisk);
    const sameIp = cfg.serverIp === cfg.clientIp;
    const issues = [];
    if (ram < distro.minRam) issues.push(`RAM ${ram}MB below ${distro.label} min (${distro.minRam}MB)`);
    if (disk < distro.minDisk) issues.push(`Disk ${disk}GB tight (min ${distro.minDisk}GB)`);
    if (sameIp) issues.push(`Server IP and Client IP cannot both be ${cfg.serverIp}`);
    return {
      ok: issues.length === 0,
      distro,
      message: issues.length === 0
        ? `Ready: ${distro.label} | ${ram} MB RAM | ${disk} GB Disk | ${cfg.serverIp} <-> ${cfg.clientIp}`
        : `Warning: ${issues.join(' • ')}`
    };
  }

  window.PKIWeb = {
    DISTROS,
    DEFAULTS,
    getConfig,
    saveConfig,
    resetConfig,
    populateDistroSelect,
    hydrateForm,
    readForm,
    copyText,
    renderGroups,
    ipv4ReverseParts,
    checkSysReqs
  };
})();

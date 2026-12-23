/* SecurityReportApp - analisi passiva di sicurezza web */
(function () {
  'use strict';

  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  }

  function normalizeUrl(raw) {
    raw = (raw || '').trim();
    if (!raw) return null;
    if (!/^https?:\/\//i.test(raw)) raw = 'https://' + raw;
    try {
      const u = new URL(raw);
      if (!u.hostname) return null;
      return u.toString().replace(/\/$/, '');
    } catch (e) { return null; }
  }

  async function fetchHeaders(url) {
    const apiUrl = 'https://api.domainee.dev/v1/tools/http-header-checker?url=' + encodeURIComponent(url);
    try {
      const r = await fetch(apiUrl, { method: 'GET', credentials: 'omit' });
      if (!r.ok) return { ok: false, status: r.status, headers: {}, error: 'Servizio header non disponibile (' + r.status + ').' };
      const json = await r.json();
      if (!json || !json.ok || !json.data) return { ok: false, status: 0, headers: {}, error: (json && json.error && json.error.message) || 'Risposta non valida.' };
      const headers = {};
      (json.data.headers || []).forEach(h => { headers[String(h.name).toLowerCase()] = h.value; });
      return { ok: true, status: json.data.status || 0, headers, finalUrl: url };
    } catch (e) {
      return { ok: false, status: 0, headers: {}, error: 'Impossibile recuperare gli header: ' + (e && e.message ? e.message : e) };
    }
  }

  async function fetchBody(url) {
    try {
      const r = await fetch(url, { method: 'GET', mode: 'cors', redirect: 'follow', credentials: 'omit' });
      const text = await r.text();
      if (text && text.length > 0) return { ok: true, status: r.status, text, finalUrl: r.url };
    } catch (e) { /* fallthrough */ }
    try {
      const r = await fetch('https://api.allorigins.win/raw?url=' + encodeURIComponent(url), { method: 'GET', credentials: 'omit' });
      const text = await r.text();
      if (text && text.length > 0) return { ok: true, status: r.status, text, finalUrl: url };
    } catch (e) { /* fallthrough */ }
    return { ok: false, status: 0, text: '', error: 'Impossibile recuperare il corpo della pagina.' };
  }

  const findings = [];
  let totalWeight = 0;
  let earnedWeight = 0;

  function addFinding(f) {
    findings.push(f);
    totalWeight += f.weight || 0;
    if (f.status === 'pass') earnedWeight += (f.weight || 0);
    else if (f.status === 'warn') earnedWeight += (f.weight || 0) * 0.5;
  }

  function header(headers, name) { return headers[name.toLowerCase()] || null; }

  async function checkTransport(target, hdr) {
    const u = new URL(target);
    addFinding({
      id: 'T1', category: 'Trasporto', title: 'Connessione HTTPS',
      status: u.protocol === 'https:' ? 'pass' : 'fail',
      weight: 10,
      detail: u.protocol === 'https:' ? 'Il sito usa HTTPS.' : 'Il sito non usa HTTPS: il traffico è in chiaro.',
      fix: 'Abilita HTTPS con un certificato valido (Let\'s Encrypt) e redirigi tutto il traffico HTTP su HTTPS.'
    });

    let redirectOk = false;
    if (u.protocol === 'https:') {
      const httpUrl = target.replace(/^https:/i, 'http:');
      try {
        const r = await fetch(httpUrl, { method: 'GET', mode: 'no-cors', redirect: 'follow', credentials: 'omit' });
        if (r && r.url && r.url.toLowerCase().startsWith('https:')) redirectOk = true;
        if (r && r.redirected) redirectOk = true;
      } catch (e) { /* fallthrough */ }
      const hr = await fetchHeaders(httpUrl);
      if (hr.ok && hr.status >= 300 && hr.status < 400) redirectOk = true;
    }
    addFinding({
      id: 'T2', category: 'Trasporto', title: 'Redirect HTTP → HTTPS',
      status: u.protocol !== 'https:' ? 'fail' : (redirectOk ? 'pass' : 'warn'),
      weight: 5,
      detail: u.protocol !== 'https:' ? 'Non applicabile: sito non HTTPS.' :
        (redirectOk ? 'HTTP viene rediretto su HTTPS.' : 'Non è stato rilevato un redirect automatico da HTTP a HTTPS.'),
      fix: 'Configura il server per redirigere (301) tutte le richieste HTTP su HTTPS.'
    });

    const hsts = header(hdr, 'strict-transport-security');
    let hstsLong = false;
    if (hsts) {
      const m = hsts.match(/max-age=(\d+)/i);
      const ma = m ? parseInt(m[1], 10) : 0;
      hstsLong = ma >= 15552000;
    }
    addFinding({
      id: 'T3', category: 'Trasporto', title: 'Header HSTS (Strict-Transport-Security)',
      status: hsts ? 'pass' : 'fail',
      weight: 10,
      detail: hsts ? ('Presente: ' + hsts) : 'Header HSTS assente.',
      fix: 'Aggiungi: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'
    });
    addFinding({
      id: 'T4', category: 'Trasporto', title: 'HSTS max-age ≥ 6 mesi',
      status: !hsts ? 'fail' : (hstsLong ? 'pass' : 'warn'),
      weight: 5,
      detail: hsts ? ('max-age = ' + ((hsts.match(/max-age=(\d+)/i) || [,'0'])[1]) + ' secondi.') : 'HSTS assente.',
      fix: 'Imposta max-age ad almeno 15552000 (6 mesi), idealmente 31536000 (1 anno).'
    });
  }

  function checkHeaders(hdr) {
    const h = hdr;
    const csp = header(h, 'content-security-policy');
    addFinding({
      id: 'H1', category: 'Header di sicurezza', title: 'Content-Security-Policy (CSP)',
      status: csp ? 'pass' : 'fail',
      weight: 8,
      detail: csp ? ('Presente: ' + csp) : 'Header CSP assente.',
      fix: 'Definisci una CSP restrittiva, es. "default-src \'self\'; object-src \'none\'; base-uri \'self\'".'
    });
    if (csp) {
      const unsafe = /unsafe-inline|unsafe-eval|\*/.test(csp);
      addFinding({
        id: 'H2', category: 'Header di sicurezza', title: 'CSP senza direttive permissive',
        status: unsafe ? 'warn' : 'pass',
        weight: 4,
        detail: unsafe ? 'La CSP contiene direttive permissive (unsafe-inline/eval o *).' : 'La CSP non usa direttive permissive evidenti.',
        fix: 'Rimuovi \'unsafe-inline\', \'unsafe-eval\' e i wildcard; usa nonce o hash per gli script.'
      });
    } else {
      addFinding({ id: 'H2', category: 'Header di sicurezza', title: 'CSP senza direttive permissive', status: 'fail', weight: 4, detail: 'CSP assente.', fix: 'Implementa una CSP.' });
    }

    const xfo = header(h, 'x-frame-options');
    const fa = csp && /frame-ancestors/i.test(csp);
    addFinding({
      id: 'H3', category: 'Header di sicurezza', title: 'Protezione clickjacking (X-Frame-Options / frame-ancestors)',
      status: (xfo || fa) ? 'pass' : 'fail',
      weight: 6,
      detail: xfo ? ('X-Frame-Options: ' + xfo) : (fa ? 'frame-ancestors presente nella CSP.' : 'Nessuna protezione clickjacking.'),
      fix: 'Aggiungi X-Frame-Options: DENY (o SAMEORIGIN) oppure frame-ancestors nella CSP.'
    });

    const xcto = header(h, 'x-content-type-options');
    addFinding({
      id: 'H4', category: 'Header di sicurezza', title: 'X-Content-Type-Options: nosniff',
      status: (xcto && xcto.toLowerCase().includes('nosniff')) ? 'pass' : 'fail',
      weight: 6,
      detail: xcto ? ('Presente: ' + xcto) : 'Header assente.',
      fix: 'Aggiungi: X-Content-Type-Options: nosniff'
    });

    const rp = header(h, 'referrer-policy');
    addFinding({
      id: 'H5', category: 'Header di sicurezza', title: 'Referrer-Policy',
      status: rp ? 'pass' : 'warn',
      weight: 5,
      detail: rp ? ('Presente: ' + rp) : 'Header assente.',
      fix: 'Aggiungi: Referrer-Policy: strict-origin-when-cross-origin'
    });

    const pp = header(h, 'permissions-policy');
    addFinding({
      id: 'H6', category: 'Header di sicurezza', title: 'Permissions-Policy',
      status: pp ? 'pass' : 'warn',
      weight: 5,
      detail: pp ? ('Presente: ' + pp) : 'Header assente.',
      fix: 'Aggiungi Permissions-Policy per limitare API del browser (camera, microfono, geolocalizzazione, ecc.).'
    });

    const coop = header(h, 'cross-origin-opener-policy');
    addFinding({
      id: 'H7', category: 'Header di sicurezza', title: 'Cross-Origin-Opener-Policy (COOP)',
      status: coop ? 'pass' : 'warn',
      weight: 4,
      detail: coop ? ('Presente: ' + coop) : 'Header assente.',
      fix: 'Aggiungi: Cross-Origin-Opener-Policy: same-origin'
    });

    const coep = header(h, 'cross-origin-embedder-policy');
    addFinding({
      id: 'H8', category: 'Header di sicurezza', title: 'Cross-Origin-Embedder-Policy (COEP)',
      status: coep ? 'pass' : 'warn',
      weight: 4,
      detail: coep ? ('Presente: ' + coep) : 'Header assente.',
      fix: 'Aggiungi: Cross-Origin-Embedder-Policy: require-corp (se compatibile con le risorse).'
    });

    const corp = header(h, 'cross-origin-resource-policy');
    addFinding({
      id: 'H9', category: 'Header di sicurezza', title: 'Cross-Origin-Resource-Policy (CORP)',
      status: corp ? 'pass' : 'warn',
      weight: 3,
      detail: corp ? ('Presente: ' + corp) : 'Header assente.',
      fix: 'Aggiungi: Cross-Origin-Resource-Policy: same-origin'
    });

    const xss = header(h, 'x-xss-protection');
    let xssStatus = 'pass';
    if (xss && xss.includes('1')) xssStatus = 'warn';
    addFinding({
      id: 'H10', category: 'Header di sicurezza', title: 'X-XSS-Protection non attivo (legacy)',
      status: xssStatus,
      weight: 3,
      detail: xss ? ('Presente: ' + xss) : 'Assente (consigliato: 0).',
      fix: 'Imposta X-XSS-Protection: 0 e affidati alla CSP.'
    });

    const server = header(h, 'server');
    const verboseServer = server && /\d/.test(server);
    addFinding({
      id: 'H11', category: 'Header di sicurezza', title: 'Header Server non rivela versione',
      status: server ? (verboseServer ? 'warn' : 'pass') : 'pass',
      weight: 4,
      detail: server ? ('Server: ' + server) : 'Header Server assente.',
      fix: 'Configura il server per non esporre versione/software (es. "Server: (hidden)").'
    });

    const xpb = header(h, 'x-powered-by');
    addFinding({
      id: 'H12', category: 'Header di sicurezza', title: 'Assenza di X-Powered-By',
      status: xpb ? 'fail' : 'pass',
      weight: 4,
      detail: xpb ? ('Presente: ' + xpb) : 'Header X-Powered-By assente.',
      fix: 'Rimuovi l\'header X-Powered-By dalla configurazione del server/framework.'
    });
  }

  function checkCookies(hdr) {
    const sc = header(hdr, 'set-cookie');
    if (!sc) {
      addFinding({ id: 'C0', category: 'Cookie', title: 'Cookie di sessione presenti', status: 'info', weight: 0, detail: 'Nessun Set-Cookie rilevato nella risposta principale.', fix: 'Nessuna azione.' });
      addFinding({ id: 'C1', category: 'Cookie', title: 'Flag Secure sui cookie', status: 'info', weight: 0, detail: 'Nessun cookie da valutare.', fix: '-' });
      addFinding({ id: 'C2', category: 'Cookie', title: 'Flag HttpOnly sui cookie', status: 'info', weight: 0, detail: 'Nessun cookie da valutare.', fix: '-' });
      addFinding({ id: 'C3', category: 'Cookie', title: 'Attributo SameSite sui cookie', status: 'info', weight: 0, detail: 'Nessun cookie da valutare.', fix: '-' });
      return;
    }
    const cookies = sc.split(/,(?=[^;]+?=)/).map(c => c.trim()).filter(Boolean);
    const total = cookies.length;
    let secure = 0, httpOnly = 0, sameSite = 0;
    cookies.forEach(c => {
      const low = c.toLowerCase();
      if (low.includes('secure')) secure++;
      if (low.includes('httponly')) httpOnly++;
      if (low.includes('samesite')) sameSite++;
    });
    addFinding({
      id: 'C1', category: 'Cookie', title: 'Flag Secure sui cookie',
      status: secure === total ? 'pass' : (secure > 0 ? 'warn' : 'fail'),
      weight: 5,
      detail: secure + '/' + total + ' cookie hanno il flag Secure.',
      fix: 'Aggiungi il flag Secure a tutti i cookie (solo HTTPS).'
    });
    addFinding({
      id: 'C2', category: 'Cookie', title: 'Flag HttpOnly sui cookie',
      status: httpOnly === total ? 'pass' : (httpOnly > 0 ? 'warn' : 'fail'),
      weight: 5,
      detail: httpOnly + '/' + total + ' cookie hanno il flag HttpOnly.',
      fix: 'Aggiungi il flag HttpOnly ai cookie di sessione per bloccare l\'accesso via JavaScript.'
    });
    addFinding({
      id: 'C3', category: 'Cookie', title: 'Attributo SameSite sui cookie',
      status: sameSite === total ? 'pass' : (sameSite > 0 ? 'warn' : 'fail'),
      weight: 5,
      detail: sameSite + '/' + total + ' cookie hanno SameSite.',
      fix: 'Imposta SameSite=Lax o Strict su tutti i cookie.'
    });
  }

  function checkForms(html, baseUrl) {
    if (!html) {
      addFinding({ id: 'F0', category: 'Form', title: 'Form presenti nella pagina', status: 'info', weight: 0, detail: 'Corpo pagina non disponibile.', fix: '-' });
      addFinding({ id: 'F1', category: 'Form', title: 'Metodo POST per form sensibili', status: 'info', weight: 0, detail: '-', fix: '-' });
      addFinding({ id: 'F2', category: 'Form', title: 'Campi password di tipo password', status: 'info', weight: 0, detail: '-', fix: '-' });
      addFinding({ id: 'F3', category: 'Form', title: 'Token CSRF nei form', status: 'info', weight: 0, detail: '-', fix: '-' });
      addFinding({ id: 'F4', category: 'Form', title: 'Autocomplete appropriato', status: 'info', weight: 0, detail: '-', fix: '-' });
      addFinding({ id: 'F5', category: 'Form', title: 'Action dei form su HTTPS', status: 'info', weight: 0, detail: '-', fix: '-' });
      return;
    }
    const parser = new DOMParser();
    const doc = parser.parseFromString(html, 'text/html');
    const forms = Array.from(doc.querySelectorAll('form'));
    if (forms.length === 0) {
      addFinding({ id: 'F0', category: 'Form', title: 'Form presenti nella pagina', status: 'info', weight: 0, detail: 'Nessun form trovato nella pagina principale.', fix: '-' });
      addFinding({ id: 'F1', category: 'Form', title: 'Metodo POST per form sensibili', status: 'info', weight: 0, detail: 'Nessun form da valutare.', fix: '-' });
      addFinding({ id: 'F2', category: 'Form', title: 'Campi password di tipo password', status: 'info', weight: 0, detail: 'Nessun form da valutare.', fix: '-' });
      addFinding({ id: 'F3', category: 'Form', title: 'Token CSRF nei form', status: 'info', weight: 0, detail: 'Nessun form da valutare.', fix: '-' });
      addFinding({ id: 'F4', category: 'Form', title: 'Autocomplete appropriato', status: 'info', weight: 0, detail: 'Nessun form da valutare.', fix: '-' });
      addFinding({ id: 'F5', category: 'Form', title: 'Action dei form su HTTPS', status: 'info', weight: 0, detail: 'Nessun form da valutare.', fix: '-' });
      return;
    }
    let postOk = 0, pwOk = 0, csrfOk = 0, acOk = 0, httpsAction = 0;
    let sensitiveForms = 0;
    forms.forEach(f => {
      const method = (f.getAttribute('method') || 'get').toLowerCase();
      const hasPw = !!f.querySelector('input[type="password"]');
      if (hasPw) sensitiveForms++;
      if (hasPw && method === 'post') postOk++;
      const pwFields = f.querySelectorAll('input[type="password"], input[name*="pass" i]');
      let allPwTyped = true;
      pwFields.forEach(inp => { if (inp.getAttribute('type') !== 'password') allPwTyped = false; });
      if (pwFields.length === 0 || allPwTyped) pwOk++;
      const csrfField = f.querySelector('input[name*="csrf" i], input[name*="token" i], input[name="_token"]');
      if (csrfField) csrfOk++;
      const ac = f.getAttribute('autocomplete');
      if (hasPw) {
        if (ac === 'off' || ac === 'current-password' || ac === 'new-password') acOk++;
      } else {
        acOk++;
      }
      const action = f.getAttribute('action') || '';
      let actionUrl = action;
      if (action && !/^https?:\/\//i.test(action)) {
        try { actionUrl = new URL(action, baseUrl).href; } catch (e) {}
      }
      if (!action || /^https:/i.test(actionUrl)) httpsAction++;
    });
    const n = forms.length;

    addFinding({
      id: 'F1', category: 'Form', title: 'Metodo POST per form con password',
      status: sensitiveForms === 0 ? 'info' : (postOk === sensitiveForms ? 'pass' : 'fail'),
      weight: sensitiveForms === 0 ? 0 : 5,
      detail: sensitiveForms === 0 ? 'Nessun form con password.' : (postOk + '/' + sensitiveForms + ' form sensibili usano POST.'),
      fix: 'Usa method="POST" per i form che trasmettono credenziali o dati sensibili.'
    });
    addFinding({
      id: 'F2', category: 'Form', title: 'Campi password di tipo password',
      status: pwOk === n ? 'pass' : 'fail',
      weight: 5,
      detail: pwOk + '/' + n + ' form hanno i campi password correttamente tipizzati.',
      fix: 'Usa <input type="password"> per i campi password.'
    });
    addFinding({
      id: 'F3', category: 'Form', title: 'Token CSRF nei form',
      status: sensitiveForms === 0 ? 'info' : (csrfOk >= sensitiveForms ? 'pass' : 'warn'),
      weight: sensitiveForms === 0 ? 0 : 5,
      detail: sensitiveForms === 0 ? 'Nessun form sensibile.' : (csrfOk + '/' + sensitiveForms + ' form sensibili hanno un campo token.'),
      fix: 'Aggiungi un token CSRF nascosto in ogni form che modifica stato.'
    });
    addFinding({
      id: 'F4', category: 'Form', title: 'Autocomplete appropriato',
      status: acOk === n ? 'pass' : 'warn',
      weight: 3,
      detail: acOk + '/' + n + ' form hanno autocomplete appropriato.',
      fix: 'Imposta autocomplete="current-password"/"new-password" o "off" dove necessario.'
    });
    addFinding({
      id: 'F5', category: 'Form', title: 'Action dei form su HTTPS',
      status: httpsAction === n ? 'pass' : 'fail',
      weight: 4,
      detail: httpsAction + '/' + n + ' form inviano a URL HTTPS.',
      fix: 'Assicurati che l\'action dei form punti a URL HTTPS.'
    });
  }

  async function checkExposed(origin, deep) {
    const probes = [
      { path: '/.git/HEAD', sig: 'ref:', label: '.git/HEAD' },
      { path: '/.env', sig: null, label: '.env' },
      { path: '/.env.local', sig: null, label: '.env.local' },
      { path: '/.env.production', sig: null, label: '.env.production' },
      { path: '/config.php', sig: null, label: 'config.php' },
      { path: '/wp-config.php', sig: null, label: 'wp-config.php' },
      { path: '/backup.zip', sig: null, label: 'backup.zip' },
      { path: '/backup.sql', sig: null, label: 'backup.sql' },
      { path: '/db.sql', sig: null, label: 'db.sql' },
      { path: '/.htaccess', sig: null, label: '.htaccess' },
      { path: '/server-status', sig: null, label: 'server-status' },
      { path: '/.DS_Store', sig: null, label: '.DS_Store' },
      { path: '/package.json', sig: '"name"', label: 'package.json' },
      { path: '/composer.json', sig: null, label: 'composer.json' },
      { path: '/web.config', sig: null, label: 'web.config' },
      { path: '/.well-known/security.txt', sig: null, label: 'security.txt' }
    ];
    const exposed = [];
    let securityTxt = false;
    if (deep) {
      for (const p of probes) {
        const r = await fetchHeaders(origin + p.path);
        if (r.ok && r.status === 200) {
          if (p.path === '/.well-known/security.txt') {
            securityTxt = true;
            continue;
          }
          exposed.push(p.label);
        }
      }
    }
    const gitExposed = exposed.includes('.git/HEAD');
    const envExposed = exposed.includes('.env') || exposed.includes('.env.local') || exposed.includes('.env.production');
    const backupExposed = exposed.includes('backup.zip') || exposed.includes('backup.sql') || exposed.includes('db.sql');
    const configExposed = exposed.includes('config.php') || exposed.includes('wp-config.php') || exposed.includes('web.config') || exposed.includes('composer.json') || exposed.includes('package.json') || exposed.includes('.htaccess') || exposed.includes('server-status') || exposed.includes('.DS_Store');

    addFinding({
      id: 'E1', category: 'File esposti', title: 'Repository .git non esposto',
      status: gitExposed ? 'fail' : 'pass',
      weight: 5,
      detail: gitExposed ? '.git/HEAD è accessibile pubblicamente.' : 'Nessun .git/HEAD esposto.',
      fix: 'Blocca l\'accesso a /.git/ (es. regola nginx/Apache) e non deployare il repo.'
    });
    addFinding({
      id: 'E2', category: 'File esposti', title: 'File .env non esposto',
      status: envExposed ? 'fail' : 'pass',
      weight: 5,
      detail: envExposed ? 'File .env accessibile pubblicamente.' : 'Nessun .env esposto.',
      fix: 'Nega l\'accesso ai file .env e sposta i segreti fuori dalla webroot.'
    });
    addFinding({
      id: 'E3', category: 'File esposti', title: 'Backup/config non esposti',
      status: (backupExposed || configExposed) ? 'fail' : 'pass',
      weight: 5,
      detail: exposed.length ? ('File esposti: ' + exposed.join(', ')) : 'Nessun file sensibile esposto.',
      fix: 'Rimuovi o nega l\'accesso a backup, config e manifest dalla webroot.'
    });
    addFinding({
      id: 'E4', category: 'File esposti', title: 'security.txt presente',
      status: securityTxt ? 'pass' : 'info',
      weight: 0,
      detail: securityTxt ? 'security.txt presente.' : 'security.txt assente (consigliato).',
      fix: 'Pubblica /.well-known/security.txt con contatti per la segnalazione di vulnerabilità.'
    });

    let dirListing = false;
    const r = await fetchHeaders(origin + '/__no_such_dir_xyz__/');
    if (r.ok && r.status === 200) {
      dirListing = false;
    }
    addFinding({
      id: 'E5', category: 'File esposti', title: 'Directory listing disabilitato',
      status: dirListing ? 'fail' : 'pass',
      weight: 4,
      detail: dirListing ? 'Directory listing abilitato.' : 'Nessun directory listing rilevato (verifica manuale consigliata).',
      fix: 'Disabilita il directory listing nella configurazione del server.'
    });
  }

  async function checkVersions(html, hdr) {
    const h = hdr;
    const server = header(h, 'server') || '';
    const xpb = header(h, 'x-powered-by') || '';
    const gen = header(h, 'x-generator') || '';
    const sigs = [];
    const low = (html || '').toLowerCase();
    if (low.includes('wp-content') || low.includes('wordpress')) sigs.push('WordPress');
    if (low.includes('__next')) sigs.push('Next.js');
    if (low.includes('vue')) sigs.push('Vue');
    if (low.includes('ng-version') || low.includes('angular')) sigs.push('Angular');
    if (low.includes('jquery')) sigs.push('jQuery');
    if (low.includes('bootstrap')) sigs.push('Bootstrap');
    const metaGen = ((html || '').match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i) || [,''])[1];
    const disclosed = (server && /\d/.test(server)) || (xpb && /\d/.test(xpb)) || !!metaGen || sigs.length > 0;
    addFinding({
      id: 'V1', category: 'Versioni e disclosure', title: 'Versioni software non esposte',
      status: disclosed ? 'warn' : 'pass',
      weight: 4,
      detail: 'Server: ' + (server || '-') + '; X-Powered-By: ' + (xpb || '-') + '; Generator: ' + (metaGen || '-') + (sigs.length ? '; firme: ' + sigs.join(', ') : ''),
      fix: 'Nascondi versioni in header e meta generator; rimuovi firme non necessarie.'
    });
    addFinding({
      id: 'V2', category: 'Versioni e disclosure', title: 'Meta generator non presente',
      status: metaGen ? 'warn' : 'pass',
      weight: 4,
      detail: metaGen ? ('Generator: ' + metaGen) : 'Nessun meta generator.',
      fix: 'Rimuovi il tag <meta name="generator">.'
    });
    const mapRefs = ((html || '').match(/sourceMappingURL=([^\s]+)/g) || []);
    addFinding({
      id: 'V3', category: 'Versioni e disclosure', title: 'Source map non referenziate',
      status: mapRefs.length ? 'warn' : 'pass',
      weight: 3,
      detail: mapRefs.length ? ('Trovate ' + mapRefs.length + ' sourceMappingURL.') : 'Nessuna sourceMappingURL.',
      fix: 'Non pubblicare source map in produzione.'
    });
    addFinding({
      id: 'V4', category: 'Versioni e disclosure', title: 'Firme di framework limitate',
      status: sigs.length > 3 ? 'warn' : 'pass',
      weight: 3,
      detail: sigs.length ? ('Firme rilevate: ' + sigs.join(', ')) : 'Nessuna firma evidente.',
      fix: 'Riduci le firme di framework/librerie esposte nel markup.'
    });
  }

  async function runScan(target, opts) {
    findings.length = 0;
    totalWeight = 0;
    earnedWeight = 0;
    $('#result').hidden = true;
    $('#status').hidden = false;
    $('#status').textContent = 'Recupero header...';
    $('#progress').hidden = false;
    setProgress(5, 'Recupero header HTTP');

    const hdr = await fetchHeaders(target);
    if (!hdr.ok) {
      $('#status').textContent = hdr.error || 'Errore nel recupero degli header.';
      $('#progress').hidden = true;
      return null;
    }
    setProgress(20, 'Controllo trasporto');
    await checkTransport(target, hdr.headers);

    setProgress(35, 'Analisi header di sicurezza');
    checkHeaders(hdr.headers);

    setProgress(50, 'Analisi cookie');
    checkCookies(hdr.headers);

    setProgress(60, 'Recupero corpo pagina');
    const bodyRes = await fetchBody(target);
    const html = bodyRes.ok ? bodyRes.text : '';

    setProgress(65, 'Analisi form');
    checkForms(html, target);

    setProgress(75, 'Controllo file esposti');
    await checkExposed(new URL(target).origin, opts.deep);

    setProgress(90, 'Analisi versioni');
    await checkVersions(html, hdr.headers);

    setProgress(100, 'Completato');
    const score = totalWeight > 0 ? Math.round((earnedWeight / totalWeight) * 100) : 0;
    return { target, date: new Date().toISOString(), score, findings: findings.slice() };
  }

  function setProgress(pct, text) {
    $('#barFill').style.width = pct + '%';
    $('#progressText').textContent = text;
  }

  function scoreLabel(score) {
    if (score >= 85) return 'Eccellente';
    if (score >= 70) return 'Buono';
    if (score >= 50) return 'Discreto';
    if (score >= 30) return 'Scarso';
    return 'Critico';
  }

  function renderResult(r) {
    $('#scoreValue').textContent = r.score;
    $('#scoreLabel').textContent = scoreLabel(r.score);
    $('#scoreSummary').textContent = r.findings.length + ' controlli eseguiti su ' + r.target;
    const container = $('#findings');
    container.innerHTML = '';
    const cats = [];
    const map = {};
    r.findings.forEach(f => {
      if (!map[f.category]) { map[f.category] = []; cats.push(f.category); }
      map[f.category].push(f);
    });
    cats.forEach(cat => {
      const h = document.createElement('h2');
      h.textContent = cat;
      h.style.marginTop = '12px';
      container.appendChild(h);
      map[cat].forEach(f => {
        const div = document.createElement('div');
        div.className = 'finding ' + f.status;
        div.innerHTML =
          '<div class="finding-head">' +
            '<span class="finding-title">' + esc(f.title) + '</span>' +
            '<span class="badge ' + f.status + '">' + statusText(f.status) + '</span>' +
          '</div>' +
          '<div class="finding-detail">' + esc(f.detail) + '</div>' +
          (f.fix && f.fix !== '-' ? '<div class="finding-fix"><strong>Come sistemare:</strong> ' + esc(f.fix) + '</div>' : '');
        container.appendChild(div);
      });
    });
    $('#result').hidden = false;
  }

  function statusText(s) {
    return { pass: 'OK', warn: 'Attenzione', fail: 'Problema', info: 'Info' }[s] || s;
  }

  function getHistory() {
    try { return JSON.parse(localStorage.getItem('sr_history') || '[]'); } catch (e) { return []; }
  }
  function setHistory(h) { localStorage.setItem('sr_history', JSON.stringify(h)); }
  function saveHistory(r) {
    const h = getHistory();
    h.unshift({ target: r.target, date: r.date, score: r.score, findings: r.findings });
    if (h.length > 20) h.length = 20;
    setHistory(h);
  }
  function renderHistory() {
    const list = $('#historyList');
    list.innerHTML = '';
    const h = getHistory();
    if (h.length === 0) { list.innerHTML = '<p class="lead">Nessuna scansione salvata.</p>'; return; }
    h.forEach((item, idx) => {
      const div = document.createElement('div');
      div.className = 'hist-item';
      div.innerHTML =
        '<h3>' + esc(item.target) + '</h3>' +
        '<div class="hist-meta">Punteggio: ' + item.score + '/100 — ' + new Date(item.date).toLocaleString('it-IT') + '</div>' +
        '<button data-idx="' + idx + '" class="secondary" style="margin-top:8px;">Visualizza</button>';
      list.appendChild(div);
    });
    list.querySelectorAll('button[data-idx]').forEach(b => {
      b.addEventListener('click', () => {
        const item = getHistory()[parseInt(b.dataset.idx, 10)];
        const r = { target: item.target, date: item.date, score: item.score, findings: item.findings };
        switchView('scan');
        renderResult(r);
        $('#result').hidden = false;
      });
    });
  }

  function getBcrypt() {
    if (window.bcrypt) return window.bcrypt;
    if (window.dcodeIO && window.dcodeIO.bcrypt) return window.dcodeIO.bcrypt;
    return null;
  }
  function getUsers() {
    try { return JSON.parse(localStorage.getItem('sr_users') || '[]'); } catch (e) { return []; }
  }
  function setUsers(u) { localStorage.setItem('sr_users', JSON.stringify(u)); }
  function getCurrentUser() { return localStorage.getItem('sr_current_user'); }
  function setCurrentUser(u) { if (u) localStorage.setItem('sr_current_user', u); else localStorage.removeItem('sr_current_user'); }

  async function register(user, pass) {
    user = (user || '').trim();
    if (!user || !pass) throw new Error('Inserisci nome utente e password.');
    const users = getUsers();
    if (users.some(u => u.username === user)) throw new Error('Nome utente già esistente.');
    const bc = getBcrypt();
    if (!bc) throw new Error('Libreria di hashing non disponibile.');
    const hash = await new Promise((resolve, reject) => {
      bc.hash(pass, 10, (err, h) => err ? reject(err) : resolve(h));
    });
    users.push({ username: user, hash: hash });
    setUsers(users);
    setCurrentUser(user);
  }
  async function login(user, pass) {
    const users = getUsers();
    const u = users.find(x => x.username === (user || '').trim());
    if (!u) throw new Error('Utente non trovato.');
    const bc = getBcrypt();
    if (!bc) throw new Error('Libreria di hashing non disponibile.');
    const ok = await new Promise((resolve, reject) => {
      bc.compare(pass, u.hash, (err, r) => err ? reject(err) : resolve(r));
    });
    if (!ok) throw new Error('Password errata.');
    setCurrentUser(u.username);
  }
  function logout() { setCurrentUser(null); }

  function refreshAuthUI() {
    const cu = getCurrentUser();
    if (cu) {
      $('#loggedOut').hidden = true;
      $('#loggedIn').hidden = false;
      $('#currentUser').textContent = cu;
    } else {
      $('#loggedOut').hidden = false;
      $('#loggedIn').hidden = true;
    }
  }

  function switchView(name) {
    $$('.view').forEach(v => { v.hidden = (v.id !== 'view-' + name); });
    $$('.navbtn').forEach(b => b.classList.toggle('active', b.dataset.view === name));
    if (name === 'history') renderHistory();
    if (name === 'account') refreshAuthUI();
  }

  function buildReportHtml(r) {
    const rows = r.findings.map(f =>
      '<tr><td>' + esc(f.category) + '</td><td>' + esc(f.title) + '</td><td>' + statusText(f.status) + '</td><td>' + esc(f.detail) + '</td><td>' + esc(f.fix === '-' ? '' : f.fix) + '</td></tr>'
    ).join('');
    return '<!DOCTYPE html><html lang="it"><head><meta charset="UTF-8"><title>Report ' + esc(r.target) + '</title>' +
      '<style>body{font-family:system-ui,Arial,sans-serif;margin:20px;color:#222}table{width:100%;border-collapse:collapse}th,td{border:1px solid #ccc;padding:8px;font-size:13px;vertical-align:top}th{background:#eee}.score{font-size:2rem;font-weight:700}</style></head><body>' +
      '<h1>Report di sicurezza</h1><p><strong>Sito:</strong> ' + esc(r.target) + '</p><p><strong>Data:</strong> ' + new Date(r.date).toLocaleString('it-IT') + '</p>' +
      '<p class="score">Punteggio: ' + r.score + '/100 — ' + scoreLabel(r.score) + '</p>' +
      '<table><thead><tr><th>Categoria</th><th>Controllo</th><th>Stato</th><th>Dettaglio</th><th>Come sistemare</th></tr></thead><tbody>' + rows + '</tbody></table>' +
      '<p style="margin-top:20px;color:#666;font-size:12px;">Generato da SecurityReportApp — analisi passiva.</p></body></html>';
  }

  let lastResult = null;

  document.addEventListener('DOMContentLoaded', () => {
    $$('.navbtn').forEach(b => b.addEventListener('click', () => switchView(b.dataset.view)));

    $('#scanForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const url = normalizeUrl($('#targetUrl').value);
      if (!url) { showStatus('Inserisci un URL valido.', true); return; }
      const btn = $('#scanBtn');
      btn.disabled = true;
      $('#status').hidden = false;
      $('#status').textContent = 'Avvio scansione...';
      $('#progress').hidden = false;
      const opts = { deep: $('#optDeep').checked };
      try {
        const r = await runScan(url, opts);
        if (!r) return;
        lastResult = r;
        renderResult(r);
        if ($('#optSave').checked) saveHistory(r);
        $('#status').hidden = true;
        $('#progress').hidden = true;
      } catch (err) {
        showStatus('Errore: ' + (err && err.message ? err.message : err), true);
      } finally {
        btn.disabled = false;
      }
    });

    $('#printBtn').addEventListener('click', () => window.print());
    $('#downloadBtn').addEventListener('click', () => {
      if (!lastResult) return;
      const html = buildReportHtml(lastResult);
      const blob = new Blob([html], { type: 'text/html' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'report-' + new URL(lastResult.target).hostname + '.html';
      a.click();
      URL.revokeObjectURL(a.href);
    });
    $('#newScanBtn').addEventListener('click', () => {
      $('#result').hidden = true;
      $('#targetUrl').value = '';
      $('#targetUrl').focus();
    });

    $('#loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const u = $('#loginUser').value;
      const p = $('#loginPass').value;
      try {
        await login(u, p);
        showAuthMsg('Accesso effettuato.', false);
        refreshAuthUI();
      } catch (err) {
        showAuthMsg(err.message, true);
      }
    });
    $('#registerBtn').addEventListener('click', async () => {
      const u = $('#loginUser').value;
      const p = $('#loginPass').value;
      try {
        await register(u, p);
        showAuthMsg('Registrazione completata.', false);
        refreshAuthUI();
      } catch (err) {
        showAuthMsg(err.message, true);
      }
    });
    $('#logoutBtn').addEventListener('click', () => { logout(); refreshAuthUI(); });

    $('#clearHistoryBtn').addEventListener('click', () => {
      if (confirm('Svuotare la cronologia?')) { setHistory([]); renderHistory(); }
    });

    refreshAuthUI();
  });

  function showStatus(msg, err) {
    const el = $('#status');
    el.hidden = false;
    el.textContent = msg;
    el.className = 'status' + (err ? ' err' : '');
  }
  function showAuthMsg(msg, err) {
    const el = $('#authMsg');
    el.textContent = msg;
    el.className = 'msg' + (err ? ' err' : ' ok');
  }
})();

export const SEVERITY_RANK = Object.freeze({
  medium: 1,
  high: 2,
  critical: 3,
});

export const RULE_META = [
  { id: 'NEXT-001', severity: 'critical', cwe: 'CWE-306', title: 'Server Action file exports async function without auth/session check' },
  { id: 'NEXT-002', severity: 'high', cwe: 'CWE-20', title: 'Server Action accepts input without schema validation' },
  { id: 'NEXT-003', severity: 'critical', cwe: 'CWE-200', title: 'Client component references non-NEXT_PUBLIC_ process.env variable' },
  { id: 'NEXT-004', severity: 'high', cwe: 'CWE-400', title: 'Uncached mongoose.connect() or MongoClient() in serverless handler' },
  { id: 'NEXT-005', severity: 'high', cwe: 'CWE-79', title: 'dangerouslySetInnerHTML without explicit sanitization' },
  { id: 'NEXT-006', severity: 'medium', cwe: 'CWE-502', title: 'Returning raw Mongoose document without .lean() or DTO serialization' },
  { id: 'NEXT-007', severity: 'high', cwe: 'CWE-601', title: 'redirect() called with unvalidated dynamic formData/searchParams input' },
  { id: 'NEXT-008', severity: 'medium', cwe: 'CWE-755', title: 'redirect() called inside try/catch (NEXT_REDIRECT gets swallowed)' },
];

function offsetToLineCol(text, idx) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < idx; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, column: idx - lastNl };
}

function lineSnippet(text, lineNumber) {
  return (text.split(/\r?\n/)[lineNumber - 1] || '').trim().slice(0, 160);
}

function blank(s) {
  return s.replace(/[^\r\n]/g, ' ');
}

function stripComments(content) {
  let out = '';
  let i = 0;
  while (i < content.length) {
    const ch = content[i];
    const next = content[i + 1];
    if (ch === '"' || ch === "'" || ch === '`') {
      const q = ch;
      out += ch;
      i++;
      while (i < content.length) {
        const c = content[i];
        out += c;
        if (c === '\\' && i + 1 < content.length) {
          out += content[i + 1];
          i += 2;
          continue;
        }
        i++;
        if (c === q) break;
      }
      continue;
    }
    if (ch === '/' && next === '/') {
      const end = content.indexOf('\n', i);
      if (end === -1) { out += blank(content.slice(i)); break; }
      out += blank(content.slice(i, end));
      i = end;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = content.indexOf('*/', i + 2);
      if (end === -1) { out += blank(content.slice(i)); break; }
      out += blank(content.slice(i, end + 2));
      i = end + 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function isSuppressed(lines, lineNum, ruleId) {
  const cur = lines[lineNum - 1] || '';
  const prev = lines[lineNum - 2] || '';
  const hit = (txt, marker) => {
    const pos = txt.indexOf(marker);
    if (pos === -1) return false;
    const toks = txt.slice(pos + marker.length).trim().split(/[\s,;]+/).map((s) => s.toUpperCase());
    return toks.includes(ruleId.toUpperCase()) || toks.includes('ALL');
  };
  return hit(cur, 'next-ignore:') || hit(prev, 'next-ignore-next-line:');
}

export function scanNextContent(content, filePath) {
  const stripped = stripComments(content);
  const lines = content.split(/\r?\n/);
  const findings = [];

  const push = (ruleId, index, remediation) => {
    const { line, column } = offsetToLineCol(content, index);
    if (isSuppressed(lines, line, ruleId)) return;
    const meta = RULE_META.find((r) => r.id === ruleId);
    findings.push({
      ruleId,
      severity: meta.severity,
      cwe: meta.cwe,
      title: meta.title,
      remediation,
      file: filePath,
      line,
      column,
      snippet: lineSnippet(content, line),
    });
  };

  const isServerAction = /^\s*['"]use server['"];?/m.test(stripped);
  const isClientComponent = /^\s*['"]use client['"];?/m.test(stripped);
  const isRouteHandler = /(?:^|\/)route\.(?:ts|tsx|js|jsx|mjs)$/i.test(filePath);

  // NEXT-001 & NEXT-002: Server Action auth and input validation
  if (isServerAction) {
    const exportedActionRe = /export\s+async\s+function\s+[a-zA-Z0-9_$]+\s*\(([^)]*)\)/g;
    const hasAuth = /\b(?:auth|getSession|getServerSession|currentUser|requireAuth|requireUser|verifySession|checkPermission)\s*\(/.test(stripped);
    const hasValidation = /\b(?:safeParse|parse|parseAsync|validate|assertValid)\s*\(|\bz\./.test(stripped);
    let m;
    while ((m = exportedActionRe.exec(stripped)) !== null) {
      if (!hasAuth) {
        push(
          'NEXT-001',
          m.index,
          'Verify caller authentication and authorization inside every exported Server Action (treat each as a public POST endpoint).'
        );
      }
      if (m[1].trim().length > 0 && !hasValidation) {
        push(
          'NEXT-002',
          m.index,
          'Validate action arguments/FormData with Zod (safeParse), Valibot, or an explicit runtime schema before mutating state.'
        );
      }
    }
  }

  // NEXT-003: non-NEXT_PUBLIC_ process.env access inside 'use client'
  if (isClientComponent) {
    const envRe = /\bprocess\.env\.([A-Z0-9_]+)/g;
    let em;
    while ((em = envRe.exec(stripped)) !== null) {
      const name = em[1];
      if (!name.startsWith('NEXT_PUBLIC_') && name !== 'NODE_ENV') {
        push(
          'NEXT-003',
          em.index,
          `Move process.env.${name} to a Server Component, Route Handler, or Server Action (only NEXT_PUBLIC_* variables belong in client components).`
        );
      }
    }
  }

  // NEXT-004: uncached mongoose.connect / new MongoClient in serverless handler or action
  if (isServerAction || isRouteHandler || /\/app\//.test(filePath)) {
    const hasGlobalCache = /\b(?:globalThis|global)\s*[.\[]/.test(stripped) && /\bcached\b|\bconn\b|\bmongooseCache\b|\bmongoClientPromise\b/i.test(stripped);
    const dbRe = /\b(?:mongoose\.connect\s*\(|new\s+MongoClient\s*\()/g;
    let dm;
    while ((dm = dbRe.exec(stripped)) !== null) {
      if (!hasGlobalCache) {
        push(
          'NEXT-004',
          dm.index,
          'Reuse a module/globalThis cached connection singleton across serverless invocations and HMR reloads instead of opening a new DB connection per request.'
        );
      }
    }
  }

  // NEXT-005: dangerouslySetInnerHTML without sanitization
  const htmlRe = /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}]+)\}\s*\}/g;
  let hm;
  while ((hm = htmlRe.exec(stripped)) !== null) {
    if (!/\b(?:sanitize|DOMPurify|escapeHtml)\b/i.test(hm[1])) {
      push(
        'NEXT-005',
        hm.index,
        'Sanitize HTML with DOMPurify/sanitize-html before passing it to dangerouslySetInnerHTML, or render structured React elements instead.'
      );
    }
  }

  // NEXT-006: returning raw Mongoose query result without .lean() in Server Actions / RSC
  if (isServerAction || (!isClientComponent && /\/app\/.*\.(?:tsx|jsx)$/.test(filePath))) {
    const rawQueryRe = /return\s+(?:await\s+)?[A-Z][a-zA-Z0-9_]*\.(?:find|findOne|findById)\s*\([^;]*;/g;
    let qm;
    while ((qm = rawQueryRe.exec(stripped)) !== null) {
      if (!/\.lean\s*\(/.test(qm[0])) {
        push(
          'NEXT-006',
          qm.index,
          'Chain .lean() and convert ObjectId/Date fields to plain strings (DTO) before returning data across the Server/Client Component boundary.'
        );
      }
    }
  }

  // NEXT-007: redirect() with unvalidated formData/searchParams input
  const redirDynRe = /\bredirect\s*\(\s*(?:formData\.get|searchParams\.get|req\.nextUrl\.searchParams\.get)\s*\(/g;
  let rdm;
  while ((rdm = redirDynRe.exec(stripped)) !== null) {
    push(
      'NEXT-007',
      rdm.index,
      'Validate redirect targets against an allowlist or ensure they are strictly relative same-origin paths (starting with "/" and not "//").'
    );
  }

  // NEXT-008: redirect() inside try { ... } catch block
  const tryBlockRe = /\btry\s*\{([\s\S]{0,600}?)\}\s*catch\b/g;
  let tm;
  while ((tm = tryBlockRe.exec(stripped)) !== null) {
    const body = tm[1];
    const rPos = body.search(/\b(?:redirect|permanentRedirect)\s*\(/);
    if (rPos !== -1 && !/\bisRedirectError\b/.test(stripped)) {
      push(
        'NEXT-008',
        tm.index + tm[0].indexOf(body) + rPos,
        'Move redirect()/permanentRedirect() outside the try/catch block (or rethrow Next redirect errors via unstable_rethrow / isRedirectError).'
      );
    }
  }

  return findings;
}

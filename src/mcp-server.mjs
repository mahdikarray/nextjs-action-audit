import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { scanNextContent } from './rules.mjs';
import { scanPath } from './scanner.mjs';

const SKILL_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'skills', 'nextjs-action-audit', 'SKILL.md');
const TOOLS = [
  {
    name: 'audit_nextjs_snippet',
    description: 'Audit Next.js Server Actions, Route Handlers, or Client Components for missing auth, validation, client env leaks, DB pooling bugs, raw RSC returns, open redirects, and try/catch redirect traps.',
    inputSchema: { type: 'object', properties: { filename: { type: 'string' }, code: { type: 'string' } }, required: ['code'], additionalProperties: false },
  },
  {
    name: 'scan_nextjs_directory',
    description: 'Scan a local Next.js app directory for Server Action and App Router issues.',
    inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'], additionalProperties: false },
  },
];

const send = (obj) => process.stdout.write(`${JSON.stringify(obj)}\n`);
const text = (data, isError = false) => ({ content: [{ type: 'text', text: typeof data === 'string' ? data : JSON.stringify(data, null, 2) }], ...(isError ? { isError: true } : {}) });

export function startMcpServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let req;
    try { req = JSON.parse(trimmed); } catch { send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); return; }
    const { id, method, params } = req;
    if (method?.startsWith('notifications/') || id === undefined) return;
    if (method === 'initialize') return send({ jsonrpc: '2.0', id, result: { protocolVersion: params?.protocolVersion || '2024-11-05', capabilities: { tools: {}, resources: {} }, serverInfo: { name: 'nextjs-action-audit', version: '1.0.0' } } });
    if (method === 'ping') return send({ jsonrpc: '2.0', id, result: {} });
    if (method === 'tools/list') return send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    if (method === 'tools/call') {
      const a = params?.arguments || {};
      if (params?.name === 'audit_nextjs_snippet') {
        const findings = scanNextContent(a.code || '', a.filename || 'actions.ts');
        return send({ jsonrpc: '2.0', id, result: text({ total: findings.length, findings }) });
      }
      if (params?.name === 'scan_nextjs_directory') {
        if (!a.path || !fs.existsSync(a.path)) return send({ jsonrpc: '2.0', id, result: text(`Path does not exist: ${a.path}`, true) });
        return send({ jsonrpc: '2.0', id, result: text(scanPath(a.path)) });
      }
      return send({ jsonrpc: '2.0', id, result: text(`Unknown tool: ${params?.name}`, true) });
    }
    if (method === 'resources/list') return send({ jsonrpc: '2.0', id, result: { resources: [{ uri: 'next://skills/nextjs-action-audit', name: 'nextjs-action-audit', mimeType: 'text/markdown' }] } });
    if (method === 'resources/read' && params?.uri === 'next://skills/nextjs-action-audit') return send({ jsonrpc: '2.0', id, result: { contents: [{ uri: params.uri, mimeType: 'text/markdown', text: fs.readFileSync(SKILL_PATH, 'utf8') }] } });
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
  });
  rl.on('close', () => process.exit(0));
}

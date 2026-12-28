---
name: nextjs-action-audit
description: Audit Next.js App Router, Server Actions ('use server'), Client Components ('use client'), and MongoDB/Mongoose integrations for missing authentication, missing schema validation, non-NEXT_PUBLIC_ env access, uncached DB connections, unsafe dangerouslySetInnerHTML, raw RSC serialization, open redirects, and redirect() trapped inside try/catch blocks.
---

# Next.js App Router & Server Actions Audit

Catch the security, serverless connection-pool, and serialization bugs unique to Next.js App Router and Server Actions.

## Rules Covered

| Rule ID | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `NEXT-001` | Critical | CWE-306 | `'use server'` exports async action without auth/session check |
| `NEXT-002` | High | CWE-20 | `'use server'` exports async action with parameters lacking schema validation |
| `NEXT-003` | Critical | CWE-200 | `'use client'` accesses non-`NEXT_PUBLIC_` `process.env` variable |
| `NEXT-004` | High | CWE-400 | Uncached `mongoose.connect()` / `new MongoClient()` in serverless route/action |
| `NEXT-005` | High | CWE-79 | `dangerouslySetInnerHTML` without explicit sanitization |
| `NEXT-006` | Medium | CWE-502 | Returning raw Mongoose query without `.lean()` / DTO serialization |
| `NEXT-007` | High | CWE-601 | `redirect()` called directly with `formData.get()` / `searchParams.get()` |
| `NEXT-008` | Medium | CWE-755 | `redirect()` / `permanentRedirect()` inside `try/catch` (swallows `NEXT_REDIRECT`) |

## Operational Checklist

1. Treat every exported Server Action as a **public HTTP POST endpoint**: authenticate, authorize ownership, and validate input with Zod/Valibot on every call.
2. Cache MongoDB/Mongoose connections on `globalThis` across serverless invocations and HMR reloads.
3. For self-hosted multi-instance Next.js deployments, set a shared `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY` across replicas so rolling deploys do not break in-flight actions.
4. Call `redirect()` **after** `try/catch` (or rethrow via `unstable_rethrow` / `isRedirectError`).
5. Run: `npx github:mahdikarray/nextjs-action-audit scan ./src --fail-on high`
6. Suppress verified exceptions inline with `// next-ignore: NEXT-001`.

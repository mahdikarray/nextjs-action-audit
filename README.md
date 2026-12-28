<p align="center">
  <img src="./assets/banner.svg" alt="nextjs-action-audit banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/mahdikarray/nextjs-action-audit/actions/workflows/ci.yml"><img src="https://github.com/mahdikarray/nextjs-action-audit/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/marketplace/actions/next-js-action-audit"><img src="https://img.shields.io/badge/GitHub%20Marketplace-Action-2088FF?logo=githubactions&logoColor=white" alt="GitHub Marketplace" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/Node-%3E%3D20-339933?logo=node.js&logoColor=white" alt="Node >= 20" />
  <img src="https://img.shields.io/badge/Dependencies-0-10b981" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/SARIF-2.1.0-0ea5e9" alt="SARIF 2.1.0" />
</p>

**Zero-dependency Next.js App Router, Server Actions, and MongoDB/Mongoose security & reliability auditor — packaged as a CLI, `SKILL.md` Agent Skill, stdio MCP server, and GitHub Action.**

## Quick Start

```bash
# Audit any Next.js App Router codebase
npx github:mahdikarray/nextjs-action-audit scan ./src --fail-on high

# Install the Agent Skill
npx github:mahdikarray/nextjs-action-audit install --target all
```

## GitHub Actions

```yaml
- uses: mahdikarray/nextjs-action-audit@v1
  with:
    path: ./src
    format: sarif
    output-file: nextjs-audit.sarif
    fail-on: high
```

## Rules

| Rule | Severity | CWE | Check |
| :--- | :---: | :--- | :--- |
| `NEXT-001` | Critical | `CWE-306` | `'use server'` exports async action without auth/session check |
| `NEXT-002` | High | `CWE-20` | `'use server'` action accepts input without schema validation |
| `NEXT-003` | Critical | `CWE-200` | `'use client'` references non-`NEXT_PUBLIC_` `process.env` variable |
| `NEXT-004` | High | `CWE-400` | Uncached `mongoose.connect()` / `new MongoClient()` in serverless handler |
| `NEXT-005` | High | `CWE-79` | `dangerouslySetInnerHTML` without explicit sanitization |
| `NEXT-006` | Medium | `CWE-502` | Returning raw Mongoose query without `.lean()` / DTO serialization |
| `NEXT-007` | High | `CWE-601` | `redirect()` called with unvalidated `formData.get()` / `searchParams.get()` |
| `NEXT-008` | Medium | `CWE-755` | `redirect()` trapped inside `try/catch` (swallows `NEXT_REDIRECT`) |

Suppress reviewed exceptions inline with `// next-ignore: NEXT-001`.

## MCP Server

```json
{
  "mcpServers": {
    "nextjs-action-audit": {
      "command": "npx",
      "args": ["-y", "github:mahdikarray/nextjs-action-audit", "mcp"]
    }
  }
}
```

## License

[Apache-2.0](./LICENSE) © [Mahdi Karray](https://github.com/mahdikarray)

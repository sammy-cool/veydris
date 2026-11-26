# Contributing to Veydris

Thank you for helping make **Veydris** an industry-leading open-source DevSecOps & Attack Surface Management platform!

---

## Local Development Setup

```bash
git clone https://github.com/sammy-cool/veydris.git
cd veydris
npm install
npx prisma generate
npx prisma db push
node scripts/seed.mjs
npm run dev
```

---

## Quality Gate Checklist (Required Before PR)

Every Pull Request must pass all verification gates cleanly with zero warnings or errors:

```bash
# 1. Unit, Integration, Coverage, Typecheck, Lint & Production Build
npm run verify

# 2. Playwright E2E, 320px Mobile Responsiveness & Accessibility
npm run test:e2e
```

---

## Engineering Standards
- **100% Free & Open Source**: Zero paid APIs, zero credit card requirements, zero proprietary SaaS dependencies.
- **Zero-Trust RBAC**: All state-mutating or sensitive API routes must enforce `enforceRbac(...)` and schema validation (`zod`).
- **Clean Code**: Follow SonarJS rules (cognitive complexity `<= 15`, zero dead stores, zero ReDoS, no duplicated logic).
- **Mobile-First & Accessible**: All UI views must render with zero horizontal overflow down to `320px` viewport width and meet WCAG 2.1 AA/AAA semantics.
- **Conventional Commits**: Use semantic commit prefixes (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`).

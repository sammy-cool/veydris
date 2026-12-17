# EUREKA — Human-Centric Design & Engineering Standard

Version 1.0 · 15 December 2026 · Priyanshu Patel

**Less artificial. More artistic. Less decoration. More personality.**

This is a reusable standard for products, portfolio sites, SaaS, developer tools, dashboards, documentation and brand assets. It expresses Priyanshu's approved creative direction. It is not a claim of certification, a universal industry design system, or a guarantee of future compatibility.

## 1. Non-negotiable principles

- Design with intent: each component, word, graphic and interaction should have a purpose. Remove visual noise before adding decoration.
- Human-centric, authentic and mature: use real photographs, actual product interfaces, meaningful diagrams, original geometry and evidence-backed content. Do not fabricate screenshots, workspace scenes, activity, user counts, testimonials, endorsements or performance metrics.
- Premium is not flashy; creative is not complicated; futuristic is not neon; timeless is not boring. Avoid generic AI-style imagery, visual gimmicks, mascot overload, indiscriminate logo walls and unnecessary effects. Playfulness is acceptable when it serves a product's actual audience and purpose.
- Clear before clever: someone unfamiliar with the product should understand what it does, who it serves and what action to take. Use plain, precise language and progressive disclosure.
- Functionality first: interactions must do real work, provide feedback and be usable with keyboard, touch and assistive technologies. Never imply a static asset is interactive.
- Preserve trust: label sample data, simulations, conceptual architecture and mock results prominently; never present them as live monitoring or actual scans. Attribute self-reported figures, define the scope of impact and protect confidential client material.
- Engineer with purpose: follow applicable official documentation for the selected framework, accessibility, security, testing and deployment. Prefer maintainable, simple architecture over fashionable dependencies.

## 2. Visual system

Default art direction: Swiss-inspired editorial typography, disciplined grid, deliberate asymmetry, a clear reading order, generous but purposeful whitespace, light surfaces, restrained borders and selective accents.

| Role | Default value | Use |
| --- | --- | --- |
| Paper | `#FAF9F6` | Light, warm primary canvas |
| Cobalt | `#2548D8` | Identity, primary action, meaningful emphasis |
| Orange | `#E76F51` | Decorative accent, small graphic marks, not normal text on ivory |
| Ink | `#191817` | Primary text |
| Muted ink | `#575653` | Supporting text |
| Accessible terracotta | `#B9432F` | Optional darker warm action/text color; test actual foreground/background pair |

Light-first is the default. Do not impose dark visual themes without a product-specific requirement or explicit approval. Dark text on light surfaces is necessary for readability. Every product can have its own expression and semantic status colors; never force identical layouts or colors on different audiences. Consolidate colors into semantic tokens (canvas, surface, text, action, border, status). Use accessible variants for text, focus indicators and controls. Check contrast on real backgrounds and states rather than assuming a hex code is accessible.

Typography: choose a readable body family and expressive headline family, use a consistent hierarchy and responsive sizing, balance line length and spacing, and avoid tiny critical labels. The portfolio's Plus Jakarta Sans and Instrument Serif are suitable examples, not mandatory fonts for other products.

Layout: use a consistent spacing scale, alignment grid and content width. Make high-priority actions obvious; avoid nested card grids or repeated pills when plain typography and dividers suffice. Use actual product screenshots only when they clarify a workflow, with meaningful captions and permission; sanitize sensitive data. Preserve exact target aspect ratios for social graphics without stretching or cropping important content.

## 3. Interaction and accessibility

- WCAG 2.2 AA target, semantic HTML, meaningful headings and names, keyboard access, visible focus, readable text, responsive reflow and usable touch targets. Evaluate normal text against 4.5:1 and large text against 3:1, plus applicable non-text contrast requirements.
- Use native controls when suitable, and genuine loading, empty, error, success and offline states as applicable. Keep existing content visible during background work; reserve layout space for skeletons. Do not add fake splash screens or artificial waits to production interactions.
- Respect reduced motion; prefer CSS/SVG and small purposeful transitions. Avoid hiding important information behind animation or hover-only discovery. A decorative image should normally have empty alt text, not a redundant announcement.
- Test primary tasks with keyboard, touch, mobile/desktop, zoom/reflow and representative browser engines. Automated accessibility scans are useful but not complete WCAG certification.

## 4. Engineering and evidence

- Choose framework-appropriate rendering and caching; keep client JavaScript and third-party requests proportionate. Optimize images, fonts and bundle delivery. Do not introduce dependencies without a concrete need.
- Keep component boundaries, semantic tokens and data/config sources clear. Prefer changes small enough to review and roll back; preserve successful quality gates and behavior. Avoid platform-dependent shell syntax and implicit locale formatting where output must be stable.
- Follow least privilege, appropriate security headers, validation, privacy and secret handling. Never expose private dashboards or collect unnecessary sensitive information.
- Define meaningful product-specific performance and test budgets. Web targets: field p75 LCP <= 2.5 s, INP <= 200 ms, CLS <= 0.1, measured separately for mobile and desktop. Lighthouse is lab data, not field certification; TBT is not INP. Do not lower budgets to hide failure or claim arbitrary 100% coverage is a universal industry requirement. Respect existing approved repository gates.
- State the evidence for each claim: source inspection, executed unit tests, browser tests, deployment, field data or user confirmation. No invented test results, fake success badges or unverified quality certifications.

## 5. Release definition of done

Before implementation, define the real audience, primary task, constraints and evidence; inspect the current code and design. Before release, validate the actual modified revision:

1. Content: authentic copy, real links, labelled demos, correct attribution, no private material or unsupported claims.
2. Visual: typography, layout, responsive reading order, semantic colors, all meaningful interaction states and final assets at exact target dimensions.
3. Accessibility: applicable automated checks plus manual keyboard, reflow and assistive-technology review.
4. Engineering: lint, strict typecheck, appropriate tests/coverage, production build, dependency/security checks and realistic browser/performance audits. Test locale/OS differences where relevant. Never equate syntax checking with a successful build.
5. Release: verify the patch against the actual baseline; retain the known-good version; inspect the deployed revision, metadata, critical user flows and audit reports. Acknowledge unexecuted checks and blockers. Prioritize evidence-backed fixes rather than cosmetic churn.

Official references (apply where relevant; verify current guidance when implementing):
- W3C WCAG 2.2: https://www.w3.org/TR/WCAG22/
- W3C contrast minimum: https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html
- Google Web Vitals: https://web.dev/articles/vitals
- Next.js image optimization: https://nextjs.org/docs/app/api-reference/components/image

## 6. How to reuse

Place this document in project documentation, for example `docs/EUREKA-DESIGN-STANDARD.md`, or in the instructions for each project. Treat it as a review rubric, not a mandate to rebuild working products or copy the portfolio's implementation. Ask whether every change improves clarity, utility, trust or craftsmanship. If it does not, leave the known-good design alone.

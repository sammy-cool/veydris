import { BRAND } from "@/config/brand";

export interface FrameworkPatch {
  nextjs: string;
  nginx: string;
  apache: string;
  express: string;
}

export function generateRemediationPatches(title: string, cweId?: string | null): FrameworkPatch {
  const lowerTitle = title.toLowerCase();
  const cwe = cweId?.toUpperCase() || "";

  // 1. Content-Security-Policy
  if (lowerTitle.includes("content-security-policy") || lowerTitle.includes("csp") || cwe === "CWE-1021" && lowerTitle.includes("csp")) {
    return {
      nextjs: `// next.config.js
module.exports = {
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          {
            key: 'Content-Security-Policy',
            value: "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; object-src 'none';",
          },
        ],
      },
    ];
  },
};`,
      nginx: `# /etc/nginx/conf.d/security-headers.conf
server {
    # Add robust Content-Security-Policy header
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; object-src 'none';" always;
}`,
      apache: `# .htaccess or /etc/apache2/apache2.conf
<IfModule mod_headers.c>
    Header always set Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; object-src 'none';"
</IfModule>`,
      express: `// server.js (Express with Helmet)
const express = require('express');
const helmet = require('helmet');
const app = express();

app.use(
  helmet.contentSecurityPolicy({
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:", "https:"],
      objectSrc: ["'none'"],
    },
  })
);`,
    };
  }

  // 2. Strict-Transport-Security (HSTS)
  if (lowerTitle.includes("strict-transport-security") || lowerTitle.includes("hsts") || cwe === "CWE-319") {
    return {
      nextjs: `// next.config.js
module.exports = {
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          {
            key: 'Strict-Transport-Security',
            value: 'max-age=31536000; includeSubDomains; preload',
          },
        ],
      },
    ];
  },
};`,
      nginx: `# /etc/nginx/conf.d/ssl.conf
server {
    listen 443 ssl http2;
    # Enforce HSTS for 1 year with all subdomains & preload readiness
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
}`,
      apache: `# .htaccess
<IfModule mod_headers.c>
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
</IfModule>`,
      express: `// server.js
const helmet = require('helmet');
app.use(
  helmet.hsts({
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true,
  })
);`,
    };
  }

  // 3. Clickjacking (X-Frame-Options)
  if (lowerTitle.includes("clickjacking") || lowerTitle.includes("x-frame-options")) {
    return {
      nextjs: `// next.config.js
module.exports = {
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          { key: 'X-Frame-Options', value: 'DENY' },
        ],
      },
    ];
  },
};`,
      nginx: `# /etc/nginx/conf.d/security.conf
add_header X-Frame-Options "DENY" always;`,
      apache: `# .htaccess
<IfModule mod_headers.c>
    Header always set X-Frame-Options "DENY"
</IfModule>`,
      express: `// server.js
const helmet = require('helmet');
app.use(helmet.frameguard({ action: 'deny' }));`,
    };
  }

  // 4. MIME-Sniffing (X-Content-Type-Options)
  if (lowerTitle.includes("mime") || lowerTitle.includes("x-content-type-options") || cwe === "CWE-16") {
    return {
      nextjs: `// next.config.js
module.exports = {
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
        ],
      },
    ];
  },
};`,
      nginx: `# /etc/nginx/conf.d/security.conf
add_header X-Content-Type-Options "nosniff" always;`,
      apache: `# .htaccess
<IfModule mod_headers.c>
    Header always set X-Content-Type-Options "nosniff"
</IfModule>`,
      express: `// server.js
const helmet = require('helmet');
app.use(helmet.noSniff());`,
    };
  }

  // 5. Sensitive Dotfile or Git / Env Exposure
  if (lowerTitle.includes(".git") || lowerTitle.includes(".env") || lowerTitle.includes("backup") || cwe === "CWE-538" || cwe === "CWE-552") {
    return {
      nextjs: `// middleware.ts (Next.js Edge Middleware)
import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

export function middleware(req: NextRequest) {
  const path = req.nextUrl.pathname;
  if (path.startsWith('/.git') || path.startsWith('/.env') || path.endsWith('.bak')) {
    return new NextResponse('Access Denied', { status: 403 });
  }
  return NextResponse.next();
}`,
      nginx: `# /etc/nginx/sites-available/default
server {
    # Block hidden files (.git, .env, .htaccess) and backup files
    location ~ /\\.(?!well-known) {
        deny all;
        access_log off;
        log_not_found off;
    }
    location ~* \\.(bak|config|sql|tar|gz)$ {
        deny all;
    }
}`,
      apache: `# .htaccess
# Deny access to hidden dotfiles (.git, .env)
<FilesMatch "^\\.">
    Order allow,deny
    Deny from all
</FilesMatch>
<FilesMatch "\\.(bak|env|sql|config)$">
    Order allow,deny
    Deny from all
</FilesMatch>`,
      express: `// server.js (Express Static File Protection)
const express = require('express');
const app = express();

app.use((req, res, next) => {
  if (req.path.includes('/.git') || req.path.includes('/.env') || req.path.endsWith('.bak')) {
    return res.status(403).send('Forbidden: Access to sensitive system path denied.');
  }
  next();
});`,
    };
  }

  // 6. SQL Injection
  if (lowerTitle.includes("sql") || cwe === "CWE-89") {
    return {
      nextjs: `// app/api/items/route.ts (Parameterized Prisma/SQL Query)
import { prisma } from '@/lib/db/prisma';

export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const q = searchParams.get('q') || '';

  // SAFE: Parameterized prepared query prevents SQL syntax injection
  const results = await prisma.$queryRaw\`
    SELECT id, name, description FROM items WHERE name LIKE \${'%' + q + '%'}
  \`;
  return Response.json(results);
}`,
      nginx: `# /etc/nginx/conf.d/waf-rules.conf
# Lightweight Layer 7 Query String Inspection (Regex block)
if ($query_string ~* "(union.*select|concat.*\\(|0x[0-9a-f]+|;--|drop\\s+table)") {
    return 403;
}`,
      apache: `# .htaccess (ModSecurity / Rewrite Engine Query Filter)
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{QUERY_STRING} (union.*select|drop.*table|--|;|') [NC]
    RewriteRule ^ - [F,L]
</IfModule>`,
      express: `// db.js (Parameterized Prepared Statements)
const pool = require('./db');

async function searchUser(query) {
  // SAFE: Bound parameters are escaped by MySQL/Postgres driver
  const [rows] = await pool.execute(
    'SELECT id, username, email FROM users WHERE username = ?',
    [query]
  );
  return rows;
}`,
    };
  }

  // 7. Reflected Cross-Site Scripting (XSS)
  if (lowerTitle.includes("xss") || lowerTitle.includes("scripting") || cwe === "CWE-79") {
    return {
      nextjs: `// app/components/UserProfile.tsx
// SAFE: React automatically escapes interpolated JSX variables
export function UserProfile({ untrustedInput }: { untrustedInput: string }) {
  // Do NOT use dangerouslySetInnerHTML
  return <div>Welcome, {untrustedInput}</div>;
}`,
      nginx: `# /etc/nginx/conf.d/xss-defense.conf
# Enforce modern Content-Security-Policy & disable legacy XSS auditors
add_header X-XSS-Protection "0" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self';" always;`,
      apache: `# .htaccess
<IfModule mod_headers.c>
    Header set Content-Security-Policy "default-src 'self'; script-src 'self';"
</IfModule>`,
      express: `// utils/sanitize.js (Contextual Encoding)
const xss = require('xss');

app.get('/search', (req, res) => {
  const cleanQuery = xss(req.query.q);
  res.render('search', { query: cleanQuery });
});`,
    };
  }

  // 8. CORS Wildcard with Credentials
  if (lowerTitle.includes("cors") || cwe === "CWE-942") {
    return {
      nextjs: `// app/api/route.ts
export async function OPTIONS(req: Request) {
  const origin = req.headers.get('origin');
  const allowedOrigins = ['${BRAND.productionUrl}'];
  const isAllowed = origin && allowedOrigins.includes(origin);

  return new Response(null, {
    status: 204,
    headers: {
      'Access-Control-Allow-Origin': isAllowed ? origin : 'null',
      'Access-Control-Allow-Credentials': 'true',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    },
  });
}`,
      nginx: `# /etc/nginx/conf.d/cors.conf
map $http_origin $cors_origin {
    default "";
    "~^https://${BRAND.productionHost.replaceAll(".", "\\\\.")}$" "$http_origin";
}

server {
    add_header Access-Control-Allow-Origin $cors_origin always;
    add_header Access-Control-Allow-Credentials "true" always;
}`,
      apache: `# .htaccess
<IfModule mod_headers.c>
    SetEnvIf Origin "^https://${BRAND.productionHost.replaceAll(".", "\\.")}$" CORS_ALLOW_ORIGIN=$0
    Header always set Access-Control-Allow-Origin "%{CORS_ALLOW_ORIGIN}e" env=CORS_ALLOW_ORIGIN
    Header always set Access-Control-Allow-Credentials "true" env=CORS_ALLOW_ORIGIN
</IfModule>`,
      express: `// server.js
const cors = require('cors');

const corsOptions = {
  origin: ['${BRAND.productionUrl}'],
  credentials: true,
  optionsSuccessStatus: 200,
};

app.use(cors(corsOptions));`,
    };
  }

  // 9. DNS SPF / DMARC
  if (lowerTitle.includes("dmarc") || lowerTitle.includes("spf") || cwe === "CWE-345") {
    return {
      nextjs: `// DNS Zone Configuration (Cloudflare / Route53 / BIND)
// DMARC Policy TXT Record:
_dmarc.${BRAND.productionHost}.  IN TXT "v=DMARC1; p=reject; sp=reject; rua=mailto:${BRAND.securityEmail}; pct=100;"

// SPF Enforcement Record:
${BRAND.productionHost}.         IN TXT "v=spf1 include:_spf.google.com include:mailgun.org -all"`,
      nginx: `# Note: SPF and DMARC are DNS transport layer records, not HTTP headers.
# Configure DNS TXT records with your domain registrar or authoritative nameserver:
# TXT @       "v=spf1 include:_spf.mailprovider.com -all"
# TXT _dmarc  "v=DMARC1; p=reject; rua=mailto:${BRAND.securityEmail};"`,
      apache: `# Note: SPF and DMARC are DNS zone records, not Apache server directives.
# Add DNS TXT record for apex and _dmarc subdomain in your DNS manager.`,
      express: `// Ensure outgoing email services (Nodemailer, SendGrid) use verified domains
const nodemailer = require('nodemailer');
// Configure authenticated SMTP with DKIM and SPF aligned domain identity.`,
    };
  }

  // Default / Generic Security Patch
  return {
    nextjs: `// next.config.js
module.exports = {
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
        ],
      },
    ];
  },
};`,
    nginx: `# /etc/nginx/conf.d/security.conf
server {
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
}`,
    apache: `# .htaccess
<IfModule mod_headers.c>
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
</IfModule>`,
    express: `// server.js
const helmet = require('helmet');
app.use(helmet());`,
  };
}

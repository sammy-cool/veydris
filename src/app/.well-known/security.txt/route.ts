export async function GET() {
  const content = `# RFC 9116 Vulnerability Disclosure Policy
Contact: mailto:security@veydris.io
Expires: 2027-12-31T23:59:59.000Z
Preferred-Languages: en
Canonical: https://veydris.onrender.com/.well-known/security.txt
Policy: https://veydris.onrender.com/dashboard/api-docs
Acknowledgments: https://github.com/veydris/veydris/security/advisories
`;

  return new Response(content, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=86400, stale-while-revalidate=3600",
    },
  });
}

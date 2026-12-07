import { BRAND } from "@/config/brand";

export async function GET() {
  const content = `# RFC 9116 Vulnerability Disclosure Policy
Contact: mailto:${BRAND.securityEmail}
Contact: ${BRAND.githubSecurityAdvisoryUrl}
Expires: 2027-12-31T23:59:59.000Z
Preferred-Languages: en
Canonical: ${BRAND.productionUrl}/.well-known/security.txt
Policy: ${BRAND.githubRepoUrl}/blob/main/SECURITY.md
Acknowledgments: ${BRAND.githubSecurityAdvisoryUrl}
`;

  return new Response(content, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=86400, stale-while-revalidate=3600",
    },
  });
}

import LandingPage from "@/components/landing/LandingPage";
import { APP_META } from "@/constants";
import { PUBLIC_PAGES, homepageStructuredData, publicMetadata } from "@/config/discovery";

export const metadata = publicMetadata(PUBLIC_PAGES.home);

export default function HomePage() {
  return (
    <>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(homepageStructuredData(APP_META.version)).replace(/</g, "\\u003c") }} />
      <LandingPage />
    </>
  );
}

import '@confidential-router/ui/styles/globals.css';

import { accentScript } from '@confidential-router/ui/components/theme-provider';
import type { Metadata, Viewport } from 'next';

export const metadata: Metadata = {
  title: {
    default: 'Confidential S3',
    template: '%s · Confidential S3',
  },
  description:
    'S3-compatible object storage that runs inside a confidential environment, with per-bucket encryption and attestation-confined service accounts.',
};

export const viewport: Viewport = {
  themeColor: [
    { media: '(prefers-color-scheme: dark)', color: 'oklch(0.145 0 0)' },
    { media: '(prefers-color-scheme: light)', color: 'oklch(1 0 0)' },
  ],
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    // `className="dark"` makes dark the pre-hydration default; next-themes then takes
    // over. `suppressHydrationWarning` is required because next-themes rewrites this
    // attribute before React hydrates.
    <html lang="en" className="dark" suppressHydrationWarning>
      <head>
        {/* biome-ignore lint/security/noDangerouslySetInnerHtml: a static, self-authored blocking script is the only way to set the accent before first paint */}
        <script dangerouslySetInnerHTML={{ __html: accentScript }} />
      </head>
      <body className="font-sans antialiased">{children}</body>
    </html>
  );
}

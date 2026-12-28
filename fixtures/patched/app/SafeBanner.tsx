'use client';

import DOMPurify from 'dompurify';

export function SafeBanner({ html }) {
  const apiUrl = process.env.NEXT_PUBLIC_API_URL;
  return <div data-u={apiUrl} dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}

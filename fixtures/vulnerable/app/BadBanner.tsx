'use client';

export function BadBanner({ html }) {
  const secret = process.env.STRIPE_SECRET_KEY;
  return <div data-k={secret} dangerouslySetInnerHTML={{ __html: html }} />;
}

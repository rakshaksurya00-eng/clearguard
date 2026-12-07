import { describe, expect, it } from 'vitest';
import { renderToString } from 'react-dom/server';
import { App } from '../App';

describe('ClearGuard Web App SSR/DOM render', () => {
  it('renders onboarding setup on first entry, accessible tabs, and no hardcoded phone number', () => {
    const html = renderToString(<App />);
    expect(html).toContain('ClearGuard');
    expect(html).toContain('Set up ClearGuard for your device');
    expect(html).toContain('Your phone number (optional)');
    expect(html).toContain('Check a suspicious message, link, or call');
    expect(html).toContain('Reports &amp; Privacy');
    expect(html).not.toContain('9481775083');
    expect(html).not.toContain('Sign in with Google');
  });
});

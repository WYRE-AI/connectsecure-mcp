import { describe, expect, it } from 'vitest';
import { narrowTiers, parseToolTiers, requireTierHeader } from '../config.js';

describe('parseToolTiers', () => {
  it('defaults to read+admin when unset', () => {
    expect([...parseToolTiers(undefined)].sort()).toEqual(['admin', 'read']);
  });

  it('strips destructive unless ENABLE_DESTRUCTIVE is set', () => {
    expect([...parseToolTiers('read,admin,destructive', {})].sort()).toEqual(['admin', 'read']);
    expect([
      ...parseToolTiers('read,admin,destructive', { CONNECTSECURE_ENABLE_DESTRUCTIVE: 'true' }),
    ].sort()).toEqual(['admin', 'destructive', 'read']);
  });

  it('rejects unknown tier names', () => {
    expect(() => parseToolTiers('read,write')).toThrow(/Invalid CONNECTSECURE_TOOL_TIERS/);
  });
});

describe('requireTierHeader (fail closed)', () => {
  const configured = new Set(parseToolTiers('read,admin'));

  it('rejects missing header', () => {
    const result = requireTierHeader(configured, undefined);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error).toMatch(/Missing required X-Conduit-Tool-Tiers/);
  });

  it('rejects empty header', () => {
    const result = requireTierHeader(configured, '   ');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error).toMatch(/Empty X-Conduit-Tool-Tiers/);
  });

  it('rejects unknown-only header (does not default to admin)', () => {
    const result = requireTierHeader(configured, 'write,unknown');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error).toMatch(/names no enabled tiers/);
  });

  it('rejects destructive when not configured', () => {
    const result = requireTierHeader(configured, 'destructive');
    expect(result.ok).toBe(false);
  });

  it('accepts a narrowing grant', () => {
    const result = requireTierHeader(configured, 'read');
    expect(result.ok).toBe(true);
    if (result.ok) expect([...result.tiers]).toEqual(['read']);
  });

  it('narrowTiers never expands beyond configured', () => {
    expect([...narrowTiers(configured, 'read,admin,destructive')].sort()).toEqual(['admin', 'read']);
  });
});

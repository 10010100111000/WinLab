import { expect, it } from 'vitest';
import { normalizeDomainDnsName, normalizeNetbiosName } from './DirectoryDomain';

it('normalizes DNS case, whitespace and a single trailing dot', () => {
  expect(normalizeDomainDnsName('  Sales-1.Example. ')).toBe('sales-1.example');
  for (const invalid of ['local', 'a..b', 'a.b..', '-a.b', 'a-.b', 'a_b.c']) {
    expect(normalizeDomainDnsName(invalid)).toBeNull();
  }
});

it('limits DNS labels to 63 characters and the normalized name to 253', () => {
  const label = 'a'.repeat(63);
  const max = [label, label, label, 'b'.repeat(61)].join('.');
  expect(normalizeDomainDnsName(max)).toBe(max);
  expect(normalizeDomainDnsName(max + 'b')).toBeNull();
  expect(normalizeDomainDnsName(label + 'a.test')).toBeNull();
});

it('accepts one to fifteen NetBIOS characters with internal hyphens', () => {
  expect(normalizeNetbiosName(' x ')).toBe('X');
  expect(normalizeNetbiosName('sales-' + 'a'.repeat(9))).toBe('SALES-' + 'A'.repeat(9));
  for (const invalid of ['', '-ab', 'ab-', 'a.b', 'x'.repeat(16)]) {
    expect(normalizeNetbiosName(invalid)).toBeNull();
  }
});

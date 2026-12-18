import { describe, expect, it, vi, afterEach } from 'vitest';
import { normalizePodUrl, pinPodUrl, rejectIfRedirect } from '../pod-url.js';
import { PodUrlError } from '../types.js';
import { isPublicIp } from '../safe-url.js';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('normalizePodUrl', () => {
  it('strips path and trailing slash to origin', () => {
    expect(normalizePodUrl('https://pod401.myconnectsecure.com/apidocs/')).toBe('https://pod401.myconnectsecure.com');
    expect(normalizePodUrl('https://pod401.myconnectsecure.com/')).toBe('https://pod401.myconnectsecure.com');
  });

  it('rejects the portal host', () => {
    expect(() => normalizePodUrl('https://portal.myconnectsecure.com')).toThrow(/not portal/);
    expect(() => normalizePodUrl('https://portal.myconnectsecure.com.')).toThrow(/not portal/);
  });

  it('keeps IPv6 brackets and a non-default port on the origin', () => {
    expect(normalizePodUrl('https://[2001:db8::1]:8443/path')).toBe('https://[2001:db8::1]:8443');
  });

  it('rejects non-https', () => {
    expect(() => normalizePodUrl('http://pod401.myconnectsecure.com')).toThrow(/https/);
  });

  it('rejects empty / invalid', () => {
    expect(() => normalizePodUrl('')).toThrow(PodUrlError);
    expect(() => normalizePodUrl('not-a-url')).toThrow(PodUrlError);
  });
});

describe('SSRF rejection', () => {
  it('rejects loopback, link-local, and metadata literals', async () => {
    await expect(pinPodUrl('https://127.0.0.1')).rejects.toThrow(/non-public|rejected/i);
    await expect(pinPodUrl('https://169.254.169.254')).rejects.toThrow(/non-public|rejected/i);
    await expect(pinPodUrl('https://10.0.0.1')).rejects.toThrow(/non-public|rejected/i);
    await expect(pinPodUrl('https://192.168.1.1')).rejects.toThrow(/non-public|rejected/i);
    await expect(pinPodUrl('https://[::1]')).rejects.toThrow(/non-public/i);
  });

  it('isPublicIp matches Conduit rules for common cases', () => {
    expect(isPublicIp('8.8.8.8')).toBe(true);
    expect(isPublicIp('1.1.1.1')).toBe(true);
    expect(isPublicIp('127.0.0.1')).toBe(false);
    expect(isPublicIp('169.254.169.254')).toBe(false);
    expect(isPublicIp('10.1.2.3')).toBe(false);
    expect(isPublicIp('172.16.0.1')).toBe(false);
    expect(isPublicIp('192.168.0.1')).toBe(false);
    expect(isPublicIp('100.64.1.1')).toBe(false);
  });

  it('rejectIfRedirect throws on 3xx', () => {
    const res = new Response(null, { status: 302, headers: { Location: 'https://169.254.169.254/' } });
    expect(() => rejectIfRedirect(res)).toThrow(/redirect/);
  });
});
